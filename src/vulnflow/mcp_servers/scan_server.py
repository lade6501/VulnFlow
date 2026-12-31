"""
src/vulnflow/mcp_servers/scan_server.py
MCP tool server invoking Trivy, Grype, and Gitleaks security scanners and computing diffs.
"""

from __future__ import annotations

import ast
import json
import logging
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List

from vulnflow.adapters.input.sarif import SARIFAdapter
from vulnflow.adapters.input.trivy import TrivyAdapter
from vulnflow.contracts.finding import (
    Finding,
    FindingType,
    LocationInfo,
    SeverityLevel,
    compute_finding_id,
)
from vulnflow.mcp_servers.fastmcp import FastMCP
from vulnflow.sandbox.runner import SandboxExecutionError, default_sandbox

logger = logging.getLogger("vulnflow.mcp_servers.scan")

mcp = FastMCP(
    name="vulnflow-scan",
    description="MCP server executing security scanners and verifying post-fix finding resolution.",
)


class ScanServer:
    """Tool server executing vulnerability scans and comparing diffs over MCP."""

    def __init__(self) -> None:
        self.mcp = mcp

    def scan_source_secrets(
        self, repo_path: Path, repo: str = "workspace", *, strict: bool = False
    ) -> List[Finding]:
        """
        Deep source-code scanner for hardcoded credentials, database passwords, API keys, and PII.
        Complements container/package scanners to ensure all repository credentials generate actionable remediation plans.
        """
        findings: List[Finding] = []
        patterns = [
            ("slack", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+")),
            ("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
            ("pii-ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
            ("database-password", re.compile(r"(?i)\b(?P<name>\w*(?:database_password|db_password|db_pass|database_pass))\s*[:=]\s*[\x27\x22]([^\x27\x22]+)[\x27\x22]")),
            ("api-key", re.compile(r"(?i)\b(?P<name>\w*(?:api_key|api_secret|secret_token|access_token|auth_token))\s*[:=]\s*[\x27\x22]([^\x27\x22]+)[\x27\x22]")),
        ]
        exts = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".php", ".cs", ".yaml", ".yml", ".env"}
        skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", ".vulnflow", "dist", "build"}

        for p in repo_path.rglob("*"):
            if p.is_symlink() or not p.is_file() or (p.suffix not in exts and p.name != ".env"):
                continue
            if any(part in skip_dirs for part in p.parts):
                continue
            try:
                rel = str(p.relative_to(repo_path))
                content = p.read_text(encoding="utf-8", errors="ignore")
                occurrences: dict[tuple[str, str], int] = {}
                for line_no, line in enumerate(content.splitlines(), start=1):
                    # Skip lines already using environment variables or redaction
                    if "os.getenv" in line or "process.env" in line or "System.getenv" in line or "ENV[" in line:
                        continue
                    for rule_id, pat in patterns:
                        m = pat.search(line)
                        if m:
                            name = m.groupdict().get("name")
                            occurrence = f"line:{line_no}"
                            if name:
                                key = (rule_id, name)
                                occurrences[key] = occurrences.get(key, 0) + 1
                                occurrence = f"assignment:{name}:{occurrences[key]}"
                            fnd_id = compute_finding_id(
                                scanner="vulnflow-secret",
                                repo=repo,
                                package=f"secret:{rule_id}",
                                version=rule_id,
                                cve=[rule_id],
                                file_path=rel,
                                occurrence=occurrence,
                            )
                            findings.append(Finding(
                                id=fnd_id,
                                type=FindingType.SECRET,
                                scanner="vulnflow-secret",
                                repo=repo,
                                package=f"secret:{rule_id}",
                                version=rule_id,
                                cve=[rule_id],
                                severity=SeverityLevel.CRITICAL,
                                location=LocationInfo(file_path=rel, line=line_no),
                                fix_versions=[],
                                raw_ref=f"{rel}:{line_no}",
                                redacted=True,
                                metadata={
                                    "rule_id": rule_id,
                                    "category": "SECRET",
                                    "title": f"Hardcoded {rule_id.replace('-', ' ').title()}",
                                },
                            ))
                            break
            except Exception as exc:
                if strict:
                    raise
                logger.debug("Could not scan file %s for secrets: %s", p, exc)

        return findings

    def scan_source_sast(
        self,
        repo_path: Path,
        repo: str = "workspace",
        *,
        run_semgrep: bool = True,
        run_ruff: bool = True,
        run_builtin_ast: bool = True,
    ) -> Dict[str, Any]:
        """
        Execute local SAST scanning across Python, JS/TS, and Java using Semgrep (if installed),
        Ruff security rules (`S`), and built-in AST/structural checks.
        """
        findings: List[Finding] = []
        tools_executed: List[str] = []
        seen_locs: set[tuple[str, int | None, str]] = set()
        skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", ".vulnflow", "dist", "build", "target"}

        def _add_finding(f: Finding) -> None:
            fp = f.location.file_path if f.location else ""
            ln = f.location.line if f.location else None
            cwe_key = ",".join(sorted((f.metadata or {}).get("cwe") or f.cve or [f.package]))
            loc_key = (fp, ln, cwe_key)
            if loc_key not in seen_locs:
                seen_locs.add(loc_key)
                findings.append(f)

        # 1. Semgrep CLI if installed
        if run_semgrep:
            semgrep_bin = shutil.which("semgrep")
            if semgrep_bin:
                try:
                    sg_res = subprocess.run(
                        [semgrep_bin, "scan", "--config", "auto", "--sarif", "--quiet", "."],
                        cwd=repo_path,
                        capture_output=True,
                        text=True,
                        timeout=120,
                        check=False,
                    )
                    if sg_res.stdout.strip():
                        sg_data = json.loads(sg_res.stdout)
                        for f in SARIFAdapter().parse_data(sg_data, repo=repo, raw_ref="semgrep.sarif"):
                            _add_finding(f)
                        tools_executed.append("semgrep")
                except (OSError, subprocess.SubprocessError, ValueError) as exc:
                    logger.debug("Semgrep SAST scan skipped: %s", exc)

        # 2. Ruff Bandit security rules (`S`) on Python files
        py_files = [
            p for p in repo_path.rglob("*.py")
            if not p.is_symlink() and p.is_file() and not any(part in skip_dirs for part in p.parts)
        ]
        if run_ruff and py_files:
            venv_ruff = Path(sys.executable).parent / "ruff"
            ruff_bin = str(venv_ruff) if venv_ruff.is_file() else shutil.which("ruff")
            if ruff_bin:
                ruff_cwe = {
                    "S102": "CWE-94",
                    "S201": "CWE-489",
                    "S301": "CWE-502",
                    "S307": "CWE-94",
                    "S324": "CWE-327",
                    "S506": "CWE-502",
                    "S602": "CWE-78",
                    "S605": "CWE-78",
                    "S608": "CWE-89",
                }
                try:
                    rf_res = subprocess.run(
                        [ruff_bin, "check", "--select", "S", "--output-format", "json", "--no-cache", "."],
                        cwd=repo_path,
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    if rf_res.stdout.strip().startswith("["):
                        for item in json.loads(rf_res.stdout):
                            if not isinstance(item, dict):
                                continue
                            code = str(item.get("code") or "S000")
                            raw_fn = str(item.get("filename") or "")
                            try:
                                rel = str(Path(raw_fn).resolve().relative_to(repo_path.resolve()))
                            except ValueError:
                                rel = raw_fn
                            raw_loc = item.get("location")
                            loc: Dict[str, Any] = raw_loc if isinstance(raw_loc, dict) else {}
                            line_no = loc.get("row")
                            cwe = ruff_cwe.get(code, "CWE-20")
                            sev = SeverityLevel.HIGH if code in {"S608", "S307", "S301", "S506", "S602", "S605"} else SeverityLevel.MEDIUM
                            fnd_id = compute_finding_id(
                                scanner="ruff",
                                repo=repo,
                                package=f"sast:ruff.{code}",
                                version="0.0.0",
                                cve=[cwe],
                                file_path=rel,
                                occurrence=f"line:{line_no or 0}:ruff.{code}",
                            )
                            _add_finding(
                                Finding(
                                    id=fnd_id,
                                    type=FindingType.SAST,
                                    scanner="ruff",
                                    repo=repo,
                                    package=f"sast:ruff.{code}",
                                    version="0.0.0",
                                    cve=[cwe],
                                    severity=sev,
                                    location=LocationInfo(file_path=rel, line=line_no),
                                    raw_ref=f"{rel}:{line_no}",
                                    metadata={
                                        "rule_id": f"ruff.{code}",
                                        "cwe": [cwe],
                                        "message": str(item.get("message") or ""),
                                    },
                                )
                            )
                        tools_executed.append("ruff")
                except (OSError, subprocess.SubprocessError, ValueError) as exc:
                    logger.debug("Ruff SAST scan skipped: %s", exc)

        # 3. Built-in AST & structural SAST checks (offline zero-binary fallback)
        if run_builtin_ast and repo_path.exists():
            sql_verb = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b", re.IGNORECASE)
            for p in sorted(repo_path.rglob("*")):
                if p.is_symlink() or not p.is_file() or any(part in skip_dirs for part in p.parts):
                    continue
                suffix = p.suffix.lower()
                if suffix not in {".py", ".js", ".jsx", ".ts", ".tsx", ".java"}:
                    continue
                try:
                    rel = str(p.relative_to(repo_path))
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue

                if suffix == ".py":
                    try:
                        tree = ast.parse(text)
                    except SyntaxError:
                        continue
                    for node in ast.walk(tree):
                        if not isinstance(node, ast.Call):
                            continue
                        rule_id = ""
                        cwe = ""
                        msg = ""
                        sev = SeverityLevel.HIGH
                        if isinstance(node.func, ast.Attribute) and node.func.attr == "execute" and node.args:
                            if isinstance(node.args[0], ast.JoinedStr):
                                raw_parts = [
                                    v.value for v in node.args[0].values
                                    if isinstance(v, ast.Constant) and isinstance(v.value, str)
                                ]
                                if sql_verb.match("".join(raw_parts)):
                                    rule_id, cwe, msg = "builtin.python.sqli", "CWE-89", "Formatted SQL f-string in .execute()"
                        elif (
                            isinstance(node.func, ast.Attribute)
                            and isinstance(node.func.value, ast.Name)
                            and node.func.value.id == "yaml"
                            and node.func.attr == "load"
                            and len(node.args) == 1
                            and not node.keywords
                        ):
                            rule_id, cwe, msg = "builtin.python.yaml_load", "CWE-502", "Unsafe yaml.load() without SafeLoader"
                        elif isinstance(node.func, ast.Name) and node.func.id == "eval":
                            rule_id, cwe, msg = "builtin.python.eval", "CWE-94", "Use of unsafe eval()"
                        elif (
                            isinstance(node.func, ast.Attribute)
                            and isinstance(node.func.value, ast.Name)
                            and node.func.value.id == "pickle"
                            and node.func.attr in {"loads", "load"}
                        ):
                            rule_id, cwe, msg = "builtin.python.pickle", "CWE-502", "Insecure pickle deserialization"

                        if rule_id:
                            ln_no = getattr(node, "lineno", None)
                            fid = compute_finding_id(
                                scanner="vulnflow-sast",
                                repo=repo,
                                package=f"sast:{rule_id}",
                                version="0.0.0",
                                cve=[cwe],
                                file_path=rel,
                                occurrence=f"line:{ln_no or 0}:{rule_id}",
                            )
                            _add_finding(
                                Finding(
                                    id=fid,
                                    type=FindingType.SAST,
                                    scanner="vulnflow-sast",
                                    repo=repo,
                                    package=f"sast:{rule_id}",
                                    version="0.0.0",
                                    cve=[cwe],
                                    severity=sev,
                                    location=LocationInfo(file_path=rel, line=ln_no),
                                    raw_ref=f"{rel}:{ln_no}",
                                    metadata={"rule_id": rule_id, "cwe": [cwe], "message": msg},
                                )
                            )
                else:
                    js_java_patterns = [
                        ("builtin.xss.innerhtml", "CWE-79", re.compile(r"\.innerHTML\s*="), "Unencoded assignment to innerHTML"),
                        ("builtin.sqli.template_or_concat", "CWE-89", re.compile(r"""(?:executeQuery|execute|\.query)\s*\([^)]*(?:`[^`]*\$\{|["']\s*\+)"""), "Dynamic SQL string concatenation in query call"),
                        ("builtin.code_eval", "CWE-94", re.compile(r"\beval\s*\("), "Use of unsafe eval()"),
                    ]
                    for line_no, line in enumerate(text.splitlines(), start=1):
                        stripped = line.strip()
                        if stripped.startswith(("//", "/*", "*")):
                            continue
                        for rule_id, cwe, pat, msg in js_java_patterns:
                            if pat.search(line):
                                fid = compute_finding_id(
                                    scanner="vulnflow-sast",
                                    repo=repo,
                                    package=f"sast:{rule_id}",
                                    version="0.0.0",
                                    cve=[cwe],
                                    file_path=rel,
                                    occurrence=f"line:{line_no}:{rule_id}",
                                )
                                _add_finding(
                                    Finding(
                                        id=fid,
                                        type=FindingType.SAST,
                                        scanner="vulnflow-sast",
                                        repo=repo,
                                        package=f"sast:{rule_id}",
                                        version="0.0.0",
                                        cve=[cwe],
                                        severity=SeverityLevel.HIGH,
                                        location=LocationInfo(file_path=rel, line=line_no),
                                        raw_ref=f"{rel}:{line_no}",
                                        metadata={"rule_id": rule_id, "cwe": [cwe], "message": msg},
                                    )
                                )
            tools_executed.append("vulnflow-sast")

        return {
            "findings": findings,
            "tools_executed": tools_executed,
            "complete": bool(tools_executed),
        }

    @staticmethod
    def _manifest_dependencies(repo_path: Path) -> List[Dict[str, str]]:
        """Read dependency coordinates from the isolated checkout for policy recheck."""
        dependencies: List[Dict[str, str]] = []
        pkg_json = repo_path / "package.json"
        if pkg_json.exists():
            try:
                data = json.loads(pkg_json.read_text(encoding="utf-8"))
                for section in ("dependencies", "devDependencies"):
                    values = data.get(section, {})
                    if isinstance(values, dict):
                        for name, version in values.items():
                            dependencies.append(
                                {
                                    "package": f"npm:{name}",
                                    "version": str(version).lstrip("^~><= "),
                                    "ecosystem": "npm",
                                }
                            )
            except (OSError, json.JSONDecodeError):
                pass

        requirements = repo_path / "requirements.txt"
        if requirements.exists():
            try:
                for raw_line in requirements.read_text(encoding="utf-8").splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    match = re.match(
                        r"([A-Za-z0-9_.-]+)\s*(?:==|>=|~=|<=|>|<)?\s*([^;\s]+)?",
                        line,
                    )
                    if match:
                        dependencies.append(
                            {
                                "package": f"pip:{match.group(1)}",
                                "version": match.group(2) or "latest",
                                "ecosystem": "PyPI",
                            }
                        )
            except OSError:
                pass

        pom = repo_path / "pom.xml"
        if pom.exists():
            try:
                root = ET.parse(pom).getroot()
                namespace = ""
                if root.tag.startswith("{"):
                    namespace = root.tag.split("}", 1)[0] + "}"
                for dependency in root.findall(f".//{namespace}dependency"):
                    group = dependency.findtext(f"{namespace}groupId", "")
                    artifact = dependency.findtext(f"{namespace}artifactId", "")
                    version = dependency.findtext(f"{namespace}version", "latest")
                    if group and artifact:
                        dependencies.append(
                            {
                                "package": f"maven:{group}:{artifact}",
                                "version": version,
                                "ecosystem": "maven",
                            }
                        )
            except (OSError, ET.ParseError):
                pass
        return dependencies

    def _scan_checkout(
        self,
        repo_path: Path,
        scanner: str,
        repo_label: str,
        *,
        finding_types: List[str] | None = None,
    ) -> Dict[str, Any]:
        """Run configured SCA/SAST/Secret scanners and return explicit execution evidence."""
        findings: List[Finding] = []
        scanner_executed = False
        scan_complete = False
        error: str | None = None
        dependency_targets: list[str] = []
        sast_tools: list[str] = []
        requested_types = set(finding_types or [])
        scanner_name = scanner.lower().strip()

        run_trivy = scanner_name in {"trivy", "auto", "trivy+sast"}
        run_sast = scanner_name in {"sast", "ruff", "semgrep", "auto", "trivy+sast"} or ("sast" in requested_types)

        if not run_trivy and not run_sast:
            error = f"Live scan failed: Live scanning is unavailable for '{scanner_name}'"
            logger.warning(error)

        # 1. Run live external scanner (Trivy) for dependency CVEs and vendor tokens
        if run_trivy:
            try:
                bin_path = shutil.which("trivy")
                if not bin_path:
                    raise ValueError("Trivy is not installed")
                logger.info("Running Trivy filesystem scan on %s", repo_path)
                scanner_executed = True
                res = subprocess.run(
                    [
                        bin_path, "fs", "--config", "", "--ignorefile", "",
                        "--secret-config", "", "--scanners", "vuln,secret", "--format", "json", ".",
                    ],
                    cwd=repo_path, capture_output=True, text=True, check=False, timeout=300,
                )
                if res.returncode != 0:
                    raise ValueError(f"Trivy exited with code {res.returncode}")
                data = json.loads(res.stdout)
                results = data.get("Results") if isinstance(data, dict) else None
                if not isinstance(results, list) or not results or any(
                    not isinstance(target, dict) for target in results
                ):
                    raise ValueError("Trivy returned no usable scan targets")
                findings.extend(TrivyAdapter().parse_data(data, repo=repo_label))
                dependency_targets = [
                    str(target.get("Type", "")) for target in results
                    if target.get("Class") == "lang-pkgs"
                ]
                scan_complete = True
            except (ValueError, OSError, subprocess.SubprocessError, TypeError, AttributeError) as exc:
                # Surface Trivy failures whenever Trivy was explicitly selected, 'vuln' was requested,
                # or the repository has dependency manifests that auto/trivy+sast expected to scan.
                has_manifests = bool(self._manifest_dependencies(repo_path))
                if scanner_name == "trivy" or "vuln" in requested_types or not run_sast or has_manifests:
                    error = f"Live scan failed: {exc}"
                    logger.warning(error)

        # 2. Run live SAST scanning when requested
        if run_sast and repo_path.exists():
            if scanner_name == "semgrep" and not shutil.which("semgrep"):
                error = error or "Live scan failed: Semgrep is not installed"
            elif scanner_name == "ruff":
                sast_res = self.scan_source_sast(
                    repo_path, repo=repo_label, run_semgrep=False, run_ruff=True, run_builtin_ast=False
                )
                sast_tools = list(sast_res.get("tools_executed") or [])
                if "ruff" in sast_tools:
                    scanner_executed = True
                    scan_complete = True if not run_trivy or scan_complete or requested_types == {"sast"} else scan_complete
                    findings.extend(sast_res.get("findings") or [])
                else:
                    error = error or "Live scan failed: Ruff is unavailable or no Python files found"
            else:
                sast_res = self.scan_source_sast(repo_path, repo=repo_label)
                sast_tools = list(sast_res.get("tools_executed") or [])
                if sast_res.get("complete"):
                    scanner_executed = True
                    if not run_trivy or requested_types == {"sast"} or (scanner_name in {"auto", "trivy+sast"} and "vuln" not in requested_types):
                        scan_complete = True
                    findings.extend(sast_res.get("findings") or [])

        # 3. Augment with source-level secret, database password, API key, and PII detection
        if repo_path.exists():
            try:
                sec_findings = self.scan_source_secrets(
                    repo_path, repo=repo_label, strict=True
                )
                existing_locs = {(f.location.file_path, f.location.line) for f in findings if f.location}
                for sf in sec_findings:
                    if sf.location and (sf.location.file_path, sf.location.line) not in existing_locs:
                        findings.append(sf)
                        existing_locs.add((sf.location.file_path, sf.location.line))
            except Exception as sec_exc:
                logger.warning("Source secret scanning error: %s", sec_exc)
                scan_complete = False
                error = "Source secret scan did not complete"

        return {
            "scanner": scanner,
            "executed": scanner_executed,
            "complete": scan_complete,
            "error": error,
            "findings": [f.to_dict() for f in findings],
            "dependencies": self._manifest_dependencies(repo_path),
            "dependency_targets": dependency_targets,
            "sast_tools": sast_tools,
        }

    def scan_run(self, repo: str, scanner: str = "trivy") -> List[Dict[str, Any]]:
        """MCP tool: scan_run - Runs vulnerability scan on target repo."""
        logger.info("Executing scan_run with %s on %s", scanner, repo)
        result = self.scan_verify(repo, scanner)
        return list(result["findings"])

    def scan_verify(
        self,
        repo: str,
        scanner: str = "trivy",
        branch: str | None = None,
        finding_types: List[str] | None = None,
    ) -> Dict[str, Any]:
        """Run a branch-specific post-fix scan and fail closed if evidence is incomplete."""
        repo_path = Path(repo)
        try:
            with default_sandbox.isolated_checkout(repo_path, branch=branch) as checkout:
                revision = default_sandbox.checkout_revision(checkout)
                result = self._scan_checkout(
                    checkout, scanner, repo_label=repo, finding_types=finding_types
                )
        except (OSError, SandboxExecutionError, subprocess.SubprocessError) as exc:
            return {
                "scanner": scanner,
                "branch": branch or "HEAD",
                "executed": False,
                "complete": False,
                "error": str(exc),
                "findings": [],
            }

        if "vuln" in (finding_types or []) and not result["dependency_targets"]:
            result["complete"] = False
            result["error"] = result["error"] or "Trivy did not scan a dependency inventory"
        result["branch"] = branch or "HEAD"
        result["revision"] = revision
        return result

    def scan_diff(self, before: List[str], after: List[str]) -> Dict[str, Any]:
        """MCP tool: scan_diff - Compares findings before and after fix."""
        logger.info("Executing scan_diff (%d before, %d after)", len(before), len(after))
        resolved = [fid for fid in before if fid not in after]
        new_findings = [fid for fid in after if fid not in before]
        return {
            "resolved": resolved,
            "new": new_findings,
            "clean": len(after) == 0,
            "resolution_ratio": 1.0 if not after else round(len(resolved) / max(len(before), 1), 2),
        }


scan_server = ScanServer()


@mcp.tool(
    name="scan_run",
    description="Executes a security scanner (Trivy, Grype) against a target directory or branch.",
)
def scan_run(repo: str, scanner: str = "trivy") -> List[Dict[str, Any]]:
    return scan_server.scan_run(repo, scanner)


@mcp.tool(
    name="scan_verify",
    description="Executes a post-fix scanner on an isolated branch checkout and returns execution evidence.",
)
def scan_verify(
    repo: str,
    scanner: str = "trivy",
    branch: str | None = None,
    finding_types: List[str] | None = None,
) -> Dict[str, Any]:
    return scan_server.scan_verify(repo, scanner, branch, finding_types)


@mcp.tool(
    name="scan_diff",
    description="Compares finding IDs before and after remediation to compute resolved and new findings.",
)
def scan_diff(before: List[str], after: List[str]) -> Dict[str, Any]:
    return scan_server.scan_diff(before, after)


if __name__ == "__main__":
    mcp.run()
