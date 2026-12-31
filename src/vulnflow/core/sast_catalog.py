"""
src/vulnflow/core/sast_catalog.py
Human-readable titles, descriptions, CWE defaults, and language inference for SAST rules.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Optional

SAST_RULE_CATALOG: Dict[str, Dict[str, str]] = {
    "ruff.s102": {
        "title": "Unsafe exec() Code Execution",
        "cwe": "CWE-94",
        "description": "Executes dynamic code strings with exec(), risking arbitrary code execution.",
    },
    "ruff.s104": {
        "title": "Hardcoded Bind to All Interfaces (0.0.0.0)",
        "cwe": "CWE-605",
        "description": "Binds a network socket to 0.0.0.0, exposing the service on all network interfaces.",
    },
    "ruff.s108": {
        "title": "Insecure Temporary File Path (/tmp)",
        "cwe": "CWE-377",
        "description": "Uses a predictable /tmp path instead of Python's tempfile module, risking race/symlink attacks.",
    },
    "ruff.s113": {
        "title": "HTTP Request Missing Timeout",
        "cwe": "CWE-400",
        "description": "Performs an outbound HTTP request without a timeout, risking hung workers or denial of service.",
    },
    "ruff.s201": {
        "title": "Flask Debug Mode Enabled",
        "cwe": "CWE-489",
        "description": "Runs Flask with debug=True, exposing the interactive Werkzeug debugger and stack traces.",
    },
    "ruff.s202": {
        "title": "Unsafe tarfile.extractall() Path Traversal",
        "cwe": "CWE-22",
        "description": "Extracts tar archive members without path validation, risking arbitrary file overwrite.",
    },
    "ruff.s301": {
        "title": "Insecure pickle Deserialization",
        "cwe": "CWE-502",
        "description": "Deserializes data with pickle, which can execute arbitrary code on untrusted input.",
    },
    "ruff.s304": {
        "title": "Insecure Legacy Cipher",
        "cwe": "CWE-327",
        "description": "Uses a weak or broken symmetric cipher algorithm instead of modern AEAD encryption.",
    },
    "ruff.s307": {
        "title": "Unsafe eval() Expression Evaluation",
        "cwe": "CWE-94",
        "description": "Evaluates dynamic input with eval(), enabling arbitrary code execution.",
    },
    "ruff.s310": {
        "title": "Unvalidated URL Scheme in urllib.urlopen",
        "cwe": "CWE-22",
        "description": "Permits unexpected URL schemes such as file:// in urllib requests without scheme validation.",
    },
    "ruff.s311": {
        "title": "Non-Cryptographic Random Generator",
        "cwe": "CWE-330",
        "description": "Uses the standard random module instead of secrets for security-sensitive tokens or keys.",
    },
    "ruff.s314": {
        "title": "XML External Entity (XXE) Risk in xml.etree",
        "cwe": "CWE-611",
        "description": "Parses XML with xml.etree.ElementTree instead of defusedxml, exposing XML entity risks.",
    },
    "ruff.s324": {
        "title": "Weak Cryptographic Hash (MD5 / SHA-1)",
        "cwe": "CWE-328",
        "description": "Uses MD5 or SHA-1 for hashing; migrate to SHA-256 or a password hashing function.",
    },
    "ruff.s506": {
        "title": "Unsafe yaml.load() Without SafeLoader",
        "cwe": "CWE-502",
        "description": "Calls yaml.load() without SafeLoader, allowing arbitrary Python object instantiation.",
    },
    "ruff.s602": {
        "title": "OS Command Injection (subprocess shell=True)",
        "cwe": "CWE-78",
        "description": "Runs subprocess with shell=True, allowing command injection if arguments include user input.",
    },
    "ruff.s605": {
        "title": "OS Command Injection via os.system()",
        "cwe": "CWE-78",
        "description": "Invokes a shell command via os.system(); replace with subprocess.run([...], shell=False).",
    },
    "ruff.s608": {
        "title": "SQL Injection via String Formatting",
        "cwe": "CWE-89",
        "description": "Builds SQL statements with string formatting/concatenation instead of parameterized queries.",
    },
    "builtin.code_eval": {
        "title": "Unsafe eval() Code Execution",
        "cwe": "CWE-94",
        "description": "Evaluates dynamic input with eval(), enabling arbitrary code execution.",
    },
    "builtin.python.eval": {
        "title": "Unsafe eval() Code Execution",
        "cwe": "CWE-94",
        "description": "Evaluates dynamic Python input with eval(), enabling arbitrary code execution.",
    },
    "builtin.python.pickle": {
        "title": "Insecure pickle Deserialization",
        "cwe": "CWE-502",
        "description": "Deserializes data with pickle, which can execute arbitrary code on untrusted input.",
    },
    "builtin.python.yaml_load": {
        "title": "Unsafe yaml.load() Without SafeLoader",
        "cwe": "CWE-502",
        "description": "Calls yaml.load() without SafeLoader; replace with yaml.safe_load().",
    },
    "builtin.python.sqli": {
        "title": "SQL Injection via Formatted Query",
        "cwe": "CWE-89",
        "description": "Interpolates variables directly into a SQL query; convert to parameterized placeholders.",
    },
    "builtin.sqli.template_or_concat": {
        "title": "SQL Injection via Dynamic Query Construction",
        "cwe": "CWE-89",
        "description": "Concatenates or interpolates variables into a SQL query instead of using query parameters.",
    },
    "builtin.xss.innerhtml": {
        "title": "DOM Cross-Site Scripting via innerHTML",
        "cwe": "CWE-79",
        "description": "Assigns unescaped data to innerHTML; use textContent or a context-aware sanitizer.",
    },
}

_FILE_EXT_RE = re.compile(r"([A-Za-z0-9_./\\-]+\.(?:py|pyw|js|jsx|ts|tsx|mjs|cjs|java|kt|kts|go|rb|php|cs|rs)(?::\d+)?)", re.IGNORECASE)


def describe_sast_rule(rule_id: str, message: str = "") -> Dict[str, str]:
    """Return human-readable title, CWE, and description for a SAST rule ID."""
    clean = str(rule_id or "").strip()
    if clean.lower().startswith("sast:"):
        clean = clean[5:]
    entry = SAST_RULE_CATALOG.get(clean.lower())
    if entry:
        return {
            "rule_id": clean,
            "title": entry["title"],
            "cwe": entry["cwe"],
            "description": entry["description"],
        }

    tail = clean.split(".")[-1] if "." in clean else clean
    readable = re.sub(r"[-_]+", " ", tail).strip().title() or "Source Code Security Issue"
    return {
        "rule_id": clean or "sast",
        "title": readable,
        "cwe": "",
        "description": message.strip() or f"Remediate static analysis rule {clean}.",
    }


def extract_sast_file_location(
    *,
    root_cause_id: Optional[str] = None,
    rationale: Optional[str] = None,
    reason: Optional[str] = None,
    evidence: Optional[list[dict]] = None,
) -> Optional[str]:
    """Extract file_path[:line] from SAST evidence, root_cause_id, or rationale/reason."""
    for ev in evidence or []:
        if not isinstance(ev, dict):
            continue
        fp = str(ev.get("file_path") or ev.get("file") or "").strip()
        if fp:
            ln = ev.get("line")
            return f"{fp}:{ln}" if ln else fp

    for text in (rationale, reason):
        if text:
            m = _FILE_EXT_RE.search(text)
            if m and ":" in m.group(1):
                return m.group(1)

    rc = str(root_cause_id or "").strip()
    if rc.lower().startswith("sast-"):
        body = rc[5:]
        if ":" in body:
            candidate = body.split(":", 1)[0].strip()
            if candidate:
                return candidate

    for text in (rationale, reason):
        if text:
            m = _FILE_EXT_RE.search(text)
            if m:
                return m.group(1)
    return None


def infer_ecosystem_from_path(file_path: Optional[str]) -> Optional[str]:
    """Infer UI/API ecosystem badge from a source file path extension."""
    if not file_path:
        return None
    clean = file_path.split(":", 1)[0].strip()
    ext = Path(clean).suffix.lower()
    if ext in {".py", ".pyw", ".pyi"}:
        return "python"
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        return "npm"
    if ext in {".java", ".kt", ".kts", ".scala"}:
        return "java"
    if ext == ".go":
        return "go"
    if ext == ".rs":
        return "cargo"
    if ext == ".rb":
        return "ruby"
    if ext == ".cs":
        return "nuget"
    return None
