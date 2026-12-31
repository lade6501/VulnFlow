"""
src/vulnflow/mcp_servers/code_server.py
MCP tool server providing AST context extraction, syntax validation, API signature
inspection, and deterministic codemod runners (OpenRewrite, Semgrep, ast-grep, Ruff,
jscodeshift, and built-in Python AST security/migration codemods).
"""

from __future__ import annotations

import ast
import importlib.util
import json
import logging
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from vulnflow.core.redaction import redact_secrets
from vulnflow.mcp_servers.fastmcp import FastMCP

logger = logging.getLogger("vulnflow.mcp_servers.code")

mcp = FastMCP(
    name="vulnflow-code",
    description=(
        "MCP server for AST scope extraction, symbol reference search, syntax validation, "
        "installed package API inspection, and deterministic codemod execution."
    ),
)

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".vulnflow",
        "dist",
        "build",
        "target",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
    }
)

_SOURCE_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyw",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".java",
        ".kt",
        ".kts",
        ".go",
        ".rs",
        ".cs",
        ".rb",
        ".php",
    }
)

_RECIPE_NAME_RE = re.compile(r"^[A-Za-z0-9_.,-]+$")
_RULE_PATTERN_RE = re.compile(r"^[A-Za-z0-9_.,-]+$")
_SQL_VERB_RE = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b", re.IGNORECASE)


def _resolve_repo_file(repo_root: Path, rel_or_path: str) -> Optional[Path]:
    """Resolve a repository-relative path safely without escaping repo_root or following symlinks."""
    candidate = Path(rel_or_path)
    if candidate.is_absolute():
        if candidate.is_relative_to("/workspace"):
            candidate = candidate.relative_to("/workspace")
        elif candidate.is_relative_to(repo_root):
            candidate = candidate.relative_to(repo_root)
        else:
            return None
    target = repo_root / candidate
    try:
        resolved = target.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(repo_root) or target.is_symlink() or not resolved.is_file():
        return None
    return resolved


def _detect_language(file_path: str) -> str:
    ext = Path(file_path).suffix.lower()
    mapping = {
        ".py": "python",
        ".pyw": "python",
        ".pyi": "python",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".java": "java",
        ".kt": "kotlin",
        ".kts": "kotlin",
        ".go": "go",
        ".rs": "rust",
        ".cs": "csharp",
        ".json": "json",
    }
    return mapping.get(ext, "text")


def _find_tool_binary(name: str) -> Optional[str]:
    """Locate a CLI binary on PATH or alongside the active Python environment."""
    venv_candidate = Path(sys.executable).parent / name
    if venv_candidate.is_file():
        return str(venv_candidate)
    return shutil.which(name)


def _extract_python_ast_scope(lines: List[str], line_no: int) -> Dict[str, Any]:
    """Use Python's stdlib ast to extract imports and the enclosing function/class around line_no."""
    source = "\n".join(lines)
    imports: List[str] = []
    symbol = "<module>"
    start_line = max(1, line_no - 15)
    end_line = min(len(lines), line_no + 15)

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {
            "symbol": symbol,
            "start_line": start_line,
            "end_line": end_line,
            "imports": [ln for ln in lines[:40] if ln.lstrip().startswith(("import ", "from "))],
        }

    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            seg = ast.get_source_segment(source, node)
            if seg:
                imports.append(seg)

    best_node: Optional[ast.AST] = None
    best_span = float("inf")
    for walk_node in ast.walk(tree):
        if isinstance(walk_node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            n_start = getattr(walk_node, "lineno", None)
            n_end = getattr(walk_node, "end_lineno", None)
            if n_start is not None and n_end is not None and n_start <= line_no <= n_end:
                span = n_end - n_start
                if span < best_span:
                    best_span = span
                    best_node = walk_node

    if best_node is not None:
        symbol = getattr(best_node, "name", symbol)
        start_line = getattr(best_node, "lineno", start_line)
        end_line = getattr(best_node, "end_lineno", end_line)
        # Include decorators if present
        decs = getattr(best_node, "decorator_list", [])
        if decs:
            first_dec = min((getattr(d, "lineno", start_line) for d in decs), default=start_line)
            start_line = min(start_line, first_dec)

    return {
        "symbol": symbol,
        "start_line": start_line,
        "end_line": end_line,
        "imports": imports,
    }


def _extract_brace_scope(lines: List[str], line_no: int) -> Dict[str, Any]:
    """
    Lexical brace-aware scope extractor for Java, JS/TS, Go, Rust, and C#.
    Finds top-level imports/package headers and the enclosing method/function/class block.
    """
    imports: List[str] = []
    for ln in lines[:80]:
        stripped = ln.strip()
        if stripped.startswith(("import ", "package ", "const ", "require(", "use ", "using ")):
            if "import" in stripped or "require(" in stripped or stripped.startswith(("package ", "use ", "using ")):
                imports.append(ln)

    target_idx = max(0, min(len(lines) - 1, line_no - 1)) if lines else 0
    # Walk upward from target_idx to find the enclosing opening brace at shallower depth
    depth = 0
    start_idx = max(0, target_idx - 20)
    found_open = False
    for idx in range(target_idx, -1, -1):
        line_text = lines[idx]
        for ch in reversed(line_text):
            if ch == "}":
                depth += 1
            elif ch == "{":
                if depth == 0:
                    start_idx = idx
                    found_open = True
                    break
                depth -= 1
        if found_open:
            break

    # Include signature lines immediately preceding '{' (e.g., multi-line method signatures)
    sig_start = start_idx
    while sig_start > 0 and sig_start > start_idx - 4:
        prev = lines[sig_start - 1].strip()
        if not prev or prev.endswith((";", "}", "{")) or prev.startswith(("//", "/*", "*", "#")):
            break
        sig_start -= 1

    # Walk forward from start_idx to find matching closing brace
    end_idx = min(len(lines) - 1, target_idx + 20)
    if found_open:
        fwd_depth = 0
        saw_first = False
        for idx in range(start_idx, len(lines)):
            for ch in lines[idx]:
                if ch == "{":
                    fwd_depth += 1
                    saw_first = True
                elif ch == "}":
                    fwd_depth -= 1
                    if saw_first and fwd_depth <= 0:
                        end_idx = idx
                        break
            if saw_first and fwd_depth <= 0:
                break

    header_block = "\n".join(lines[sig_start : start_idx + 1]) if lines and sig_start < len(lines) else ""
    sym_match = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", header_block)
    if not sym_match:
        sym_match = re.search(r"\b(?:class|interface|struct|function)\s+([A-Za-z_][A-Za-z0-9_]*)", header_block)
    symbol = sym_match.group(1) if sym_match else "<block>"

    return {
        "symbol": symbol,
        "start_line": sig_start + 1,
        "end_line": end_idx + 1,
        "imports": imports,
    }


def _extract_python_api_signatures(source: str, symbol: Optional[str] = None) -> List[str]:
    """Extract public function and class signatures from a Python/.pyi module without bodies."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    sigs: List[str] = []
    sym_lower = symbol.lower() if symbol else None

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if sym_lower and sym_lower not in node.name.lower():
                continue
            args = ast.unparse(node.args)
            ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            sigs.append(f"{prefix} {node.name}({args}){ret}")
        elif isinstance(node, ast.ClassDef):
            class_match = sym_lower is None or sym_lower in node.name.lower()
            bases = ", ".join(ast.unparse(b) for b in node.bases)
            class_hdr = f"class {node.name}({bases})" if bases else f"class {node.name}"
            methods: List[str] = []
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if not class_match and sym_lower and sym_lower not in item.name.lower():
                        continue
                    args = ast.unparse(item.args)
                    ret = f" -> {ast.unparse(item.returns)}" if item.returns else ""
                    prefix = "async def" if isinstance(item, ast.AsyncFunctionDef) else "def"
                    methods.append(f"  {prefix} {item.name}({args}){ret}")
            if class_match or methods:
                sigs.append(class_hdr)
                sigs.extend(methods[:20])
    return sigs[:40]


class CodeServer:
    """MCP tool server for AST inspection, syntax validation, and deterministic codemods."""

    def __init__(self) -> None:
        self.mcp = mcp

    def capabilities(self) -> Dict[str, Any]:
        """Report available AST parsers and deterministic codemod binaries."""
        return {
            "python_ast": True,
            "tree_sitter": importlib.util.find_spec("tree_sitter") is not None,
            "libcst": importlib.util.find_spec("libcst") is not None,
            "ast_grep": _find_tool_binary("sg") or _find_tool_binary("ast-grep"),
            "semgrep": _find_tool_binary("semgrep"),
            "ruff": _find_tool_binary("ruff"),
            "maven": _find_tool_binary("mvn"),
            "java": _find_tool_binary("java"),
            "javap": _find_tool_binary("javap"),
            "node": _find_tool_binary("node"),
            "jscodeshift": _find_tool_binary("jscodeshift"),
        }

    def ast_extract_scope(
        self,
        repo_dir: str,
        file_path: str,
        line: int,
        *,
        max_chars: int = 6000,
    ) -> Dict[str, Any]:
        """Extract imports and the enclosing function/class scope around a line."""
        repo_root = Path(repo_dir).resolve()
        target = _resolve_repo_file(repo_root, file_path)
        if target is None:
            return {"status": "error", "error": f"File not accessible inside repo: {file_path}"}

        try:
            content = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return {"status": "error", "error": str(exc)}

        lines = content.splitlines()
        if not lines:
            return {
                "status": "ok",
                "file_path": target.relative_to(repo_root).as_posix(),
                "language": _detect_language(file_path),
                "symbol": "<empty>",
                "start_line": 1,
                "end_line": 1,
                "imports": [],
                "scope_code": "",
                "expanded_context": "",
            }

        clamped_line = max(1, min(len(lines), int(line)))
        lang = _detect_language(target.name)
        if lang == "python":
            info = _extract_python_ast_scope(lines, clamped_line)
        else:
            info = _extract_brace_scope(lines, clamped_line)

        start_idx = max(0, int(info["start_line"]) - 1)
        end_idx = min(len(lines), int(info["end_line"]))
        scope_code = "\n".join(lines[start_idx:end_idx])

        imports_block = "\n".join(info.get("imports", []))
        if imports_block and start_idx > 0:
            expanded = f"{imports_block}\n\n# ... (enclosing scope lines {info['start_line']}-{info['end_line']}) ...\n{scope_code}"
        else:
            expanded = scope_code

        return {
            "status": "ok",
            "file_path": target.relative_to(repo_root).as_posix(),
            "language": lang,
            "symbol": info["symbol"],
            "start_line": info["start_line"],
            "end_line": info["end_line"],
            "imports": info.get("imports", []),
            "scope_code": redact_secrets(scope_code)[:max_chars],
            "expanded_context": redact_secrets(expanded)[:max_chars],
        }

    def ast_find_references(
        self,
        repo_dir: str,
        symbol: str,
        *,
        max_results: int = 40,
    ) -> Dict[str, Any]:
        """Find cross-file AST/symbol references to a package, class, or function name."""
        clean_sym = symbol.strip()
        if not clean_sym:
            return {"status": "error", "error": "Empty symbol"}

        repo_root = Path(repo_dir).resolve()
        if not repo_root.is_dir():
            return {"status": "error", "error": "Repository directory does not exist"}

        matches: List[Dict[str, Any]] = []
        pattern = re.compile(rf"\b{re.escape(clean_sym)}\b")

        for path in sorted(repo_root.rglob("*")):
            if len(matches) >= max_results:
                break
            if path.is_symlink() or not path.is_file() or path.suffix.lower() not in _SOURCE_EXTENSIONS:
                continue
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            try:
                resolved = path.resolve()
                if not resolved.is_relative_to(repo_root):
                    continue
                text = resolved.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            rel = resolved.relative_to(repo_root).as_posix()
            lines = text.splitlines()

            if path.suffix.lower() in {".py", ".pyw"}:
                try:
                    tree = ast.parse(text)
                    seen_lines: set[int] = set()
                    for node in ast.walk(tree):
                        hit = False
                        if isinstance(node, ast.Name) and node.id == clean_sym:
                            hit = True
                        elif isinstance(node, ast.Attribute) and node.attr == clean_sym:
                            hit = True
                        elif isinstance(node, ast.Import) and any(
                            clean_sym in (a.name.split(".") + ([a.asname] if a.asname else []))
                            for a in node.names
                        ):
                            hit = True
                        elif isinstance(node, ast.ImportFrom):
                            mod = node.module or ""
                            if clean_sym in mod.split(".") or any(
                                clean_sym in (a.name, a.asname) for a in node.names
                            ):
                                hit = True
                        ln_no = getattr(node, "lineno", None)
                        if hit and ln_no and ln_no not in seen_lines:
                            seen_lines.add(ln_no)
                            snippet = lines[ln_no - 1].strip() if ln_no <= len(lines) else ""
                            matches.append(
                                {
                                    "file_path": rel,
                                    "line": ln_no,
                                    "snippet": redact_secrets(snippet)[:200],
                                }
                            )
                            if len(matches) >= max_results:
                                break
                    continue
                except SyntaxError:
                    pass

            for idx, ln in enumerate(lines, start=1):
                stripped = ln.strip()
                if stripped.startswith(("//", "#", "/*", "*")):
                    continue
                if pattern.search(ln):
                    matches.append(
                        {
                            "file_path": rel,
                            "line": idx,
                            "snippet": redact_secrets(stripped)[:200],
                        }
                    )
                    if len(matches) >= max_results:
                        break

        return {"status": "ok", "symbol": clean_sym, "matches": matches, "count": len(matches)}

    def ast_validate_syntax(self, file_path: str, content: str) -> Dict[str, Any]:
        """Validate syntactic correctness of a proposed file edit before committing."""
        lang = _detect_language(file_path)
        if lang == "python":
            try:
                ast.parse(content)
                return {"valid": True, "language": lang, "error": None}
            except SyntaxError as exc:
                return {"valid": False, "language": lang, "error": f"SyntaxError line {exc.lineno}: {exc.msg}"}

        if lang == "json":
            try:
                json.loads(content)
                return {"valid": True, "language": lang, "error": None}
            except json.JSONDecodeError as exc:
                return {"valid": False, "language": lang, "error": f"JSONDecodeError line {exc.lineno}: {exc.msg}"}

        # Lightweight balanced delimiter check for Java/JS/TS/Go/Rust/C#
        if lang in {"java", "kotlin", "javascript", "typescript", "go", "rust", "csharp"}:
            stack: List[str] = []
            pairs = {"(": ")", "[": "]", "{": "}"}
            closing = {")": "(", "]": "[", "}": "{"}
            in_str: Optional[str] = None
            escape = False
            for ch in content:
                if escape:
                    escape = False
                    continue
                if in_str:
                    if ch == "\\" and in_str != "`":
                        escape = True
                    elif ch == in_str:
                        in_str = None
                    continue
                if ch in {"'", '"', "`"}:
                    in_str = ch
                elif ch in pairs:
                    stack.append(ch)
                elif ch in closing:
                    if not stack or stack[-1] != closing[ch]:
                        return {"valid": False, "language": lang, "error": f"Unbalanced delimiter '{ch}'"}
                    stack.pop()
            if stack:
                return {"valid": False, "language": lang, "error": f"Unclosed delimiter '{stack[-1]}'"}

        return {"valid": True, "language": lang, "error": None}

    def inspect_package_api(
        self,
        repo_dir: str,
        package_name: str,
        *,
        symbol: Optional[str] = None,
        ecosystem: str = "auto",
    ) -> Dict[str, Any]:
        """Inspect installed package type stubs (.d.ts, .pyi/.py) to surface real API signatures."""
        repo_root = Path(repo_dir).resolve()
        clean_pkg = package_name.split(":", 1)[-1].strip()
        prefix = package_name.split(":", 1)[0].lower() if ":" in package_name else ""
        eco = ecosystem.lower()
        if eco == "auto":
            if prefix in {"pip", "pypi", "python"}:
                eco = "pypi"
            elif prefix in {"maven", "java"}:
                eco = "maven"
            elif prefix in {"npm", "node"}:
                eco = "npm"

        signatures: List[str] = []
        sources: List[str] = []

        if eco in {"npm", "auto"}:
            pkg_dir = repo_root / "node_modules" / clean_pkg
            if pkg_dir.is_dir() and pkg_dir.resolve().is_relative_to(repo_root / "node_modules"):
                dts_files = sorted(pkg_dir.rglob("*.d.ts"))[:6]
                for dts in dts_files:
                    try:
                        text = dts.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    rel = dts.relative_to(repo_root).as_posix()
                    sources.append(rel)
                    for ln in text.splitlines():
                        st = ln.strip()
                        if not st.startswith(("export ", "declare ", "function ", "class ", "interface ", "type ")):
                            continue
                        if symbol and symbol.lower() not in st.lower():
                            continue
                        signatures.append(st[:220])
                        if len(signatures) >= 30:
                            break

        if not signatures and eco in {"pypi", "auto"}:
            pkg_mod = clean_pkg.replace("-", "_")
            search_roots: List[Path] = []
            for venv_name in (".venv", "venv"):
                venv_dir = repo_root / venv_name
                if venv_dir.is_dir():
                    search_roots.extend(venv_dir.glob("lib/python*/site-packages"))
            for sp in search_roots:
                mod_dir = sp / pkg_mod
                py_file = sp / f"{pkg_mod}.py"
                pyi_file = sp / f"{pkg_mod}.pyi"
                candidates: List[Path] = []
                if pyi_file.is_file():
                    candidates.append(pyi_file)
                if py_file.is_file():
                    candidates.append(py_file)
                if mod_dir.is_dir():
                    candidates.extend(sorted(mod_dir.rglob("*.pyi"))[:4])
                    candidates.extend(sorted(mod_dir.rglob("*.py"))[:4])
                for cand in candidates:
                    try:
                        text = cand.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    sigs = _extract_python_api_signatures(text, symbol=symbol)
                    if sigs:
                        sources.append(cand.relative_to(repo_root).as_posix())
                        signatures.extend(sigs)
                        if len(signatures) >= 30:
                            break

        return {
            "status": "ok" if signatures else "not_found",
            "package": package_name,
            "ecosystem": eco,
            "sources": sources[:5],
            "signatures": [redact_secrets(s) for s in signatures[:30]],
        }

    def run_openrewrite(
        self,
        repo_dir: str,
        recipes: Sequence[str],
        *,
        build_tool: str = "auto",
    ) -> Dict[str, Any]:
        """Run OpenRewrite recipes via Maven or Gradle inside repo_dir and return git diff."""
        repo_root = Path(repo_dir).resolve()
        if not repo_root.is_dir():
            return {"status": "failed", "error": "Repository directory does not exist"}

        clean_recipes = [r.strip() for r in recipes if r and r.strip()]
        if not clean_recipes or any(not _RECIPE_NAME_RE.fullmatch(r) for r in clean_recipes):
            return {"status": "failed", "error": "Invalid OpenRewrite recipe specification"}

        tool = build_tool.lower()
        if tool == "auto":
            if (repo_root / "pom.xml").is_file():
                tool = "maven"
            elif (repo_root / "build.gradle").is_file() or (repo_root / "build.gradle.kts").is_file():
                tool = "gradle"

        if tool == "maven":
            mvn_bin = _find_tool_binary("mvn")
            if not mvn_bin:
                return {"status": "unavailable", "tool": "openrewrite-maven", "error": "mvn binary not installed"}
            cmd = [
                mvn_bin,
                "-B",
                "-q",
                "org.openrewrite.maven:rewrite-maven-plugin:run",
                f"-Drewrite.activeRecipes={','.join(clean_recipes)}",
            ]
        elif tool == "gradle":
            gradlew = repo_root / "gradlew"
            gradle_bin = str(gradlew) if gradlew.is_file() else _find_tool_binary("gradle")
            if not gradle_bin:
                return {"status": "unavailable", "tool": "openrewrite-gradle", "error": "gradle binary not installed"}
            cmd = [gradle_bin, "rewriteRun", f"-Drewrite.activeRecipes={','.join(clean_recipes)}"]
        else:
            return {"status": "unavailable", "tool": "openrewrite", "error": "No Maven or Gradle build manifest found"}

        return self._run_codemod_command(repo_root, cmd, tool_name=f"openrewrite-{tool}")

    def run_semgrep_autofix(
        self,
        repo_dir: str,
        *,
        config: str = "auto",
        target_paths: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """Run Semgrep deterministic autofix inside repo_dir."""
        repo_root = Path(repo_dir).resolve()
        semgrep_bin = _find_tool_binary("semgrep")
        if not semgrep_bin:
            return {"status": "unavailable", "tool": "semgrep", "error": "semgrep binary not installed"}

        safe_targets: List[str] = []
        for tp in target_paths or ["."]:
            if tp == ".":
                safe_targets.append(".")
            else:
                resolved = _resolve_repo_file(repo_root, tp)
                if resolved is not None:
                    safe_targets.append(resolved.relative_to(repo_root).as_posix())

        cmd = [semgrep_bin, "scan", "--config", config, "--autofix", "--quiet", *safe_targets]
        return self._run_codemod_command(repo_root, cmd, tool_name="semgrep")

    def ast_grep_replace(
        self,
        repo_dir: str,
        pattern: str,
        rewrite: str,
        language: str,
        *,
        target_paths: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """Run structural AST search-and-replace via ast-grep (`sg`)."""
        repo_root = Path(repo_dir).resolve()
        sg_bin = _find_tool_binary("sg") or _find_tool_binary("ast-grep")
        if not sg_bin:
            return {"status": "unavailable", "tool": "ast-grep", "error": "ast-grep (sg) binary not installed"}

        safe_targets: List[str] = []
        for tp in target_paths or ["."]:
            if tp == ".":
                safe_targets.append(".")
            else:
                resolved = _resolve_repo_file(repo_root, tp)
                if resolved is not None:
                    safe_targets.append(resolved.relative_to(repo_root).as_posix())

        cmd = [
            sg_bin,
            "run",
            "--pattern",
            pattern,
            "--rewrite",
            rewrite,
            "--lang",
            language,
            "--update-all",
            *safe_targets,
        ]
        return self._run_codemod_command(repo_root, cmd, tool_name="ast-grep")

    def run_ruff_fix(
        self,
        repo_dir: str,
        *,
        target_paths: Optional[Sequence[str]] = None,
        select: str = "S,E,F",
    ) -> Dict[str, Any]:
        """Run Ruff deterministic linter/security autofixes on Python files."""
        repo_root = Path(repo_dir).resolve()
        ruff_bin = _find_tool_binary("ruff")
        if not ruff_bin:
            return {"status": "unavailable", "tool": "ruff", "error": "ruff binary not installed"}
        if not _RULE_PATTERN_RE.fullmatch(select):
            return {"status": "failed", "tool": "ruff", "error": "Invalid ruff rule selector"}

        safe_targets: List[str] = []
        for tp in target_paths or ["."]:
            if tp == ".":
                safe_targets.append(".")
            else:
                resolved = _resolve_repo_file(repo_root, tp)
                if resolved is not None:
                    safe_targets.append(resolved.relative_to(repo_root).as_posix())
        if not safe_targets:
            return {"status": "unchanged", "tool": "ruff", "modified_files": [], "diff": ""}

        cmd = [ruff_bin, "check", "--fix", "--select", select, "--no-cache", *safe_targets]
        return self._run_codemod_command(repo_root, cmd, tool_name="ruff", allow_nonzero_unchanged=True)

    def check_python_sast_rules(
        self,
        file_path: str,
        content: str,
        *,
        select: str = "S",
    ) -> List[str]:
        """Return Ruff security rule codes (e.g. ['S602', 'S603']) triggered by in-memory Python source."""
        if Path(file_path).suffix.lower() not in {".py", ".pyw"}:
            return []
        ruff_bin = _find_tool_binary("ruff")
        if not ruff_bin or not _RULE_PATTERN_RE.fullmatch(select):
            return []
        try:
            proc = subprocess.run(
                [
                    ruff_bin,
                    "check",
                    "--select",
                    select,
                    "--output-format",
                    "json",
                    "--no-cache",
                    "--stdin-filename",
                    file_path,
                    "-",
                ],
                input=content,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            raw = (proc.stdout or "").strip()
            if not raw.startswith("["):
                return []
            items = json.loads(raw)
            return [
                str(item["code"]).upper()
                for item in items
                if isinstance(item, dict) and item.get("code")
            ]
        except (OSError, subprocess.SubprocessError, ValueError):
            return []

    def run_jscodeshift(
        self,
        repo_dir: str,
        transform_path: str,
        *,
        target_paths: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """Run a jscodeshift codemod transform on JS/TS files inside repo_dir."""
        repo_root = Path(repo_dir).resolve()
        jscs_bin = _find_tool_binary("jscodeshift")
        if not jscs_bin:
            return {"status": "unavailable", "tool": "jscodeshift", "error": "jscodeshift binary not installed"}
        transform = _resolve_repo_file(repo_root, transform_path)
        if transform is None:
            return {"status": "failed", "tool": "jscodeshift", "error": f"Transform not found: {transform_path}"}

        safe_targets = [
            resolved.relative_to(repo_root).as_posix()
            for tp in (target_paths or ["."])
            for resolved in ([repo_root] if tp == "." else [_resolve_repo_file(repo_root, tp)])
            if resolved is not None
        ]
        cmd = [jscs_bin, "-t", transform.relative_to(repo_root).as_posix(), *safe_targets]
        return self._run_codemod_command(repo_root, cmd, tool_name="jscodeshift")

    def apply_builtin_codemods(
        self,
        repo_dir: str,
        *,
        package_name: str = "",
        cwe_list: Optional[Sequence[str]] = None,
        file_paths: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """
        Apply unambiguous, built-in AST-verified deterministic codemods for common
        security fixes (CWE-89 Python f-string SQLi, CWE-502 yaml.load -> yaml.safe_load)
        and breaking dependency patterns (urllib3 six import, lodash _.first -> _.head).
        """
        repo_root = Path(repo_dir).resolve()
        if not repo_root.is_dir():
            return {"status": "failed", "error": "Repository directory does not exist"}

        clean_pkg = package_name.split(":")[-1].strip().lower()
        cwes = {str(c).strip().upper() for c in (cwe_list or []) if c}

        candidates: List[Path] = []
        if file_paths:
            for fp in file_paths:
                resolved = _resolve_repo_file(repo_root, fp)
                if resolved is not None:
                    candidates.append(resolved)
        else:
            for p in sorted(repo_root.rglob("*")):
                if p.is_symlink() or not p.is_file() or p.suffix.lower() not in {".py", ".js", ".ts", ".jsx", ".tsx"}:
                    continue
                if any(part in _SKIP_DIRS for part in p.parts):
                    continue
                candidates.append(p.resolve())

        applied_changes: List[Dict[str, Any]] = []
        for target in candidates:
            rel = target.relative_to(repo_root).as_posix()
            try:
                original = target.read_text(encoding="utf-8")
            except OSError:
                continue

            updated = original
            notes: List[str] = []

            if target.suffix.lower() == ".py":
                if clean_pkg == "urllib3":
                    new_text, count = re.subn(
                        r"^from\s+urllib3\.packages\.six\.moves\s+import\s+(urllib)\b",
                        r"import \1",
                        updated,
                        flags=re.MULTILINE,
                    )
                    if count:
                        updated = new_text
                        notes.append("Migrated urllib3 six import to stdlib import")

                if not cwes or "CWE-502" in cwes or "YAML" in " ".join(cwes):
                    py_out, yaml_applied = _codemod_python_yaml_safe_load(updated)
                    if yaml_applied:
                        updated = py_out
                        notes.append("Replaced unsafe yaml.load() with yaml.safe_load()")

                if not cwes or "CWE-89" in cwes or "SQL" in " ".join(cwes):
                    py_out, sqli_applied = _codemod_python_fstring_sqli(updated)
                    if sqli_applied:
                        updated = py_out
                        notes.append("Parameterized SQL f-string in .execute() call")

            elif target.suffix.lower() in {".js", ".ts", ".jsx", ".tsx"} and clean_pkg == "lodash":
                if "_.first(" in updated:
                    updated = updated.replace("_.first(", "_.head(")
                    notes.append("Replaced deprecated _.first() with _.head()")

            if updated != original:
                syntax = self.ast_validate_syntax(rel, updated)
                if not syntax.get("valid"):
                    logger.warning("Built-in codemod skipped %s due to syntax error: %s", rel, syntax.get("error"))
                    continue
                target.write_text(updated, encoding="utf-8")
                applied_changes.append({"file": rel, "notes": notes})

        if not applied_changes:
            return {"status": "unchanged", "tool": "builtin-ast-codemod", "modified_files": [], "changes": []}

        return {
            "status": "applied",
            "tool": "builtin-ast-codemod",
            "modified_files": [c["file"] for c in applied_changes],
            "changes": applied_changes,
        }

    def _run_codemod_command(
        self,
        repo_root: Path,
        cmd: List[str],
        *,
        tool_name: str,
        allow_nonzero_unchanged: bool = False,
    ) -> Dict[str, Any]:
        """Execute a deterministic codemod CLI safely in repo_root and inspect git diff."""
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"status": "failed", "tool": tool_name, "error": redact_secrets(str(exc))}

        diff_proc = subprocess.run(
            ["git", "diff", "--name-only"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        modified = [ln.strip() for ln in diff_proc.stdout.splitlines() if ln.strip()]

        if proc.returncode != 0 and not (allow_nonzero_unchanged and modified):
            err_text = redact_secrets((proc.stderr or proc.stdout or "").strip())[-1000:]
            if allow_nonzero_unchanged and not modified:
                return {"status": "unchanged", "tool": tool_name, "modified_files": [], "diff": "", "details": err_text}
            return {"status": "failed", "tool": tool_name, "error": err_text or f"Exit code {proc.returncode}"}

        if not modified:
            return {"status": "unchanged", "tool": tool_name, "modified_files": [], "diff": ""}

        full_diff = subprocess.run(
            ["git", "diff"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        return {
            "status": "applied",
            "tool": tool_name,
            "modified_files": modified,
            "diff": redact_secrets(full_diff)[:12000],
        }


def _codemod_python_yaml_safe_load(source: str) -> tuple[str, bool]:
    """Replace unambiguous single-argument yaml.load(x) calls with yaml.safe_load(x)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source, False

    lines = source.splitlines(keepends=True)
    edits: List[tuple[int, int, int, int, str]] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "yaml"
            and func.attr == "load"
            and len(node.args) == 1
            and not node.keywords
        ):
            if func.end_lineno is not None and func.end_col_offset is not None:
                edits.append((func.lineno, func.col_offset, func.end_lineno, func.end_col_offset, "yaml.safe_load"))

    if not edits:
        return source, False
    return _apply_line_col_edits(lines, edits), True


def _codemod_python_fstring_sqli(source: str) -> tuple[str, bool]:
    """
    Convert simple DB-API `obj.execute(f"SELECT ... {var}")` calls with safe
    variable/attribute interpolations into parameterized `obj.execute("SELECT ... ?", (var,))`.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source, False

    placeholder = "%s" if any(mod in source for mod in ("psycopg", "pymysql", "mysql.connector")) else "?"
    lines = source.splitlines(keepends=True)
    edits: List[tuple[int, int, int, int, str]] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not (isinstance(node.func, ast.Attribute) and node.func.attr == "execute"):
            continue
        if len(node.args) != 1 or node.keywords:
            continue
        arg = node.args[0]
        if not isinstance(arg, ast.JoinedStr):
            continue

        sql_parts: List[str] = []
        params: List[str] = []
        safe = True
        for val in arg.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                sql_parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                if val.conversion != -1 or val.format_spec is not None:
                    safe = False
                    break
                if not isinstance(val.value, (ast.Name, ast.Attribute, ast.Subscript)):
                    safe = False
                    break
                sql_parts.append(placeholder)
                params.append(ast.unparse(val.value))
            else:
                safe = False
                break

        if not safe or not params:
            continue
        raw_sql = "".join(sql_parts)
        if not _SQL_VERB_RE.match(raw_sql):
            continue
        # Avoid breaking SQL statements that wrap interpolated values in quotes like '{var}'
        if f"'{placeholder}'" in raw_sql or f'"{placeholder}"' in raw_sql:
            raw_sql = raw_sql.replace(f"'{placeholder}'", placeholder).replace(f'"{placeholder}"', placeholder)

        param_tuple = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
        replacement = f"{json.dumps(raw_sql)}, {param_tuple}"
        if arg.end_lineno is not None and arg.end_col_offset is not None:
            edits.append((arg.lineno, arg.col_offset, arg.end_lineno, arg.end_col_offset, replacement))

    if not edits:
        return source, False
    return _apply_line_col_edits(lines, edits), True


def _apply_line_col_edits(
    lines: List[str],
    edits: List[tuple[int, int, int, int, str]],
) -> str:
    """Apply non-overlapping (start_line, start_col, end_line, end_col, replacement) edits."""
    offsets: List[int] = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))
    text = "".join(lines)

    byte_edits: List[tuple[int, int, str]] = []
    for s_line, s_col, e_line, e_col, rep in edits:
        s_byte = offsets[s_line - 1] + len(lines[s_line - 1].encode("utf-8")[:s_col].decode("utf-8", errors="ignore"))
        e_byte = offsets[e_line - 1] + len(lines[e_line - 1].encode("utf-8")[:e_col].decode("utf-8", errors="ignore"))
        byte_edits.append((s_byte, e_byte, rep))

    for s_pos, e_pos, rep in sorted(byte_edits, key=lambda item: item[0], reverse=True):
        text = text[:s_pos] + rep + text[e_pos:]
    return text


code_server = CodeServer()
