"""
src/vulnflow/adapters/input/sarif.py
Parses generic SARIF vulnerability reports into normalized Finding models.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Union

from vulnflow.adapters.input.trivy import ScannerParseError
from vulnflow.contracts.finding import (
    Finding,
    FindingType,
    LocationInfo,
    SeverityLevel,
    compute_finding_id,
)

logger = logging.getLogger("vulnflow.adapters.input.sarif")

_CWE_RE = re.compile(r"\b(CWE-\d+)\b", re.IGNORECASE)
_SAST_SOURCE_EXTENSIONS = {
    ".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".java", ".kt", ".kts", ".go", ".rs", ".rb", ".php", ".cs",
    ".c", ".cc", ".cpp", ".h", ".hpp", ".scala", ".swift", ".html", ".htm",
}
_SAST_SCANNERS = {"semgrep", "codeql", "bandit", "spotbugs", "findsecbugs", "sonar", "sonarqube", "brakeman", "gosec", "eslint"}


def _as_dict(val: Any) -> Dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _extract_cwe_list(rule_info: Dict[str, Any], props: Dict[str, Any], msg: str) -> List[str]:
    """Extract normalized CWE identifiers (e.g., CWE-89) from SARIF rule/result metadata."""
    cwes: set[str] = set()
    rule_props = _as_dict(rule_info.get("properties"))
    sources: List[Any] = [
        rule_props.get("cwe"),
        rule_props.get("cwes"),
        rule_props.get("tags"),
        props.get("cwe"),
        props.get("cwes"),
        props.get("tags"),
        msg,
    ]
    for src in sources:
        if isinstance(src, str):
            for match in _CWE_RE.findall(src):
                cwes.add(match.upper())
        elif isinstance(src, list):
            for item in src:
                for match in _CWE_RE.findall(str(item)):
                    cwes.add(match.upper())
    return sorted(cwes)


def _extract_code_flows(res: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract bounded taint/dataflow steps (source -> sink) from SARIF codeFlows."""
    flows: List[Dict[str, Any]] = []
    for cf in (res.get("codeFlows") or [])[:3]:
        if not isinstance(cf, dict):
            continue
        for tf in (cf.get("threadFlows") or [])[:2]:
            if not isinstance(tf, dict):
                continue
            steps: List[Dict[str, Any]] = []
            for loc_entry in (tf.get("locations") or [])[:20]:
                if not isinstance(loc_entry, dict):
                    continue
                loc = _as_dict(loc_entry.get("location"))
                phys = _as_dict(loc.get("physicalLocation"))
                art = _as_dict(phys.get("artifactLocation"))
                reg = _as_dict(phys.get("region"))
                msg_obj = _as_dict(loc.get("message"))
                steps.append(
                    {
                        "file_path": str(art.get("uri") or ""),
                        "line": reg.get("startLine"),
                        "message": str(msg_obj.get("text") or ""),
                    }
                )
            if steps:
                flows.append({"steps": steps})
    return flows


def _extract_sarif_fixes(res: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract deterministic replacement proposals embedded by SARIF-producing tools."""
    fixes: List[Dict[str, Any]] = []
    for fix in (res.get("fixes") or [])[:3]:
        if not isinstance(fix, dict):
            continue
        desc = (fix.get("description") or {}).get("text", "") if isinstance(fix.get("description"), dict) else ""
        artifact_changes: List[Dict[str, Any]] = []
        for ac in (fix.get("artifactChanges") or [])[:5]:
            if not isinstance(ac, dict):
                continue
            uri = str(((ac.get("artifactLocation") or {}) if isinstance(ac.get("artifactLocation"), dict) else {}).get("uri") or "")
            replacements: List[Dict[str, Any]] = []
            for rep in (ac.get("replacements") or [])[:5]:
                if not isinstance(rep, dict):
                    continue
                reg = _as_dict(rep.get("deletedRegion"))
                ins = _as_dict(rep.get("insertedContent"))
                replacements.append(
                    {
                        "start_line": reg.get("startLine"),
                        "end_line": reg.get("endLine"),
                        "start_column": reg.get("startColumn"),
                        "end_column": reg.get("endColumn"),
                        "inserted_text": str(ins.get("text") or ""),
                    }
                )
            if uri and replacements:
                artifact_changes.append({"file_path": uri, "replacements": replacements})
        if artifact_changes:
            fixes.append({"description": str(desc), "artifact_changes": artifact_changes})
    return fixes


class SARIFAdapter:
    """Parser for standard OASIS SARIF (Static Analysis Results Interchange Format) v2.1.0."""

    def __init__(self, default_ecosystem: str = "npm") -> None:
        self.default_ecosystem = default_ecosystem

    def parse_file(self, report_path: Union[str, Path], repo: str = "workspace") -> List[Finding]:
        """Read and parse a SARIF report file from disk."""
        path = Path(report_path)
        if not path.exists():
            raise FileNotFoundError(f"SARIF report not found at {path}")

        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read().strip()
            if not content:
                return []
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ScannerParseError(f"Malformed JSON in SARIF report: {exc}") from exc

        return self.parse_data(data, repo=repo, raw_ref=str(path))

    @staticmethod
    def _is_sast_result(
        scanner_name: str,
        rule_id: str,
        file_path: str,
        props: Dict[str, Any],
        res: Dict[str, Any],
    ) -> bool:
        has_pkg_props = any(
            props.get(k) for k in ("package", "PkgName", "InstalledVersion", "version", "dependency_path")
        )
        if has_pkg_props:
            return False
        if rule_id.upper().startswith(("CVE-", "GHSA-")):
            return False
        if any(name in scanner_name for name in _SAST_SCANNERS):
            return True
        if res.get("codeFlows") or res.get("fixes"):
            return True
        if file_path and Path(file_path).suffix.lower() in _SAST_SOURCE_EXTENSIONS:
            return True
        return False

    def parse_data(
        self,
        data: Dict[str, Any],
        repo: str = "workspace",
        raw_ref: str = "report.sarif",
    ) -> List[Finding]:
        """Convert in-memory SARIF JSON structure into normalized Finding objects."""
        if not isinstance(data, dict) or "runs" not in data:
            raise ScannerParseError("Invalid SARIF document: missing top-level 'runs' array")

        findings: List[Finding] = []
        runs = data.get("runs", [])

        for run_idx, run in enumerate(runs):
            driver = run.get("tool", {}).get("driver", {})
            scanner_name = driver.get("name", "sarif").lower()

            # Map rules by ruleId for description lookups
            rule_map: Dict[str, Dict[str, Any]] = {}
            for rule in driver.get("rules", []):
                rule_id = rule.get("id")
                if rule_id:
                    rule_map[rule_id] = rule

            results = run.get("results", [])
            for res_idx, res in enumerate(results):
                rule_id = res.get("ruleId", "UNKNOWN-RULE")
                rule_info = rule_map.get(rule_id, {})

                # Severity mapping
                level = res.get("level", "warning").lower()
                if level == "error":
                    severity = SeverityLevel.HIGH
                elif level == "warning":
                    severity = SeverityLevel.MEDIUM
                elif level == "note":
                    severity = SeverityLevel.LOW
                else:
                    severity = SeverityLevel.INFO

                # Location resolution
                locations = res.get("locations", [])
                raw_file_path = ""
                start_line = None
                snippet_text = ""
                if locations:
                    phys = locations[0].get("physicalLocation", {})
                    raw_file_path = phys.get("artifactLocation", {}).get("uri", "")
                    reg = phys.get("region", {})
                    start_line = reg.get("startLine")
                    if isinstance(reg.get("snippet"), dict):
                        snippet_text = str(reg["snippet"].get("text") or "")

                props = res.get("properties", {}) if isinstance(res.get("properties"), dict) else {}
                msg = res.get("message", {}).get("text", "")
                is_sast = self._is_sast_result(scanner_name, rule_id, raw_file_path, props, res)

                if is_sast:
                    file_path = raw_file_path
                    package = f"sast:{rule_id}"
                    version = "0.0.0"
                    fix_list: List[str] = []
                    cwe_list = _extract_cwe_list(rule_info, props, msg)
                    cve_list = cwe_list if cwe_list else [rule_id]
                    dep_path: List[str] = []
                    occurrence = f"line:{start_line or 0}:{rule_id}"
                    finding_type = FindingType.SAST
                else:
                    file_path = raw_file_path or "package.json"
                    pkg_raw = props.get("package") or props.get("PkgName") or rule_id
                    if ":" not in pkg_raw:
                        package = f"{self.default_ecosystem}:{pkg_raw}"
                    else:
                        package = pkg_raw
                    version = str(props.get("version") or props.get("InstalledVersion") or "0.0.0")
                    fix_v = props.get("fix_versions") or props.get("FixedVersion") or []
                    fix_list = [fix_v] if isinstance(fix_v, str) else list(fix_v)
                    cwe_list = _extract_cwe_list(rule_info, props, msg)
                    cve_list = [rule_id]
                    raw_dep_path = props.get("dependency_path") or props.get("path")
                    if isinstance(raw_dep_path, str):
                        dep_path = [p.strip() for p in raw_dep_path.replace(">", "/").split("/") if p.strip()]
                    elif isinstance(raw_dep_path, list):
                        dep_path = [str(p) for p in raw_dep_path]
                    else:
                        dep_path = [pkg_raw]
                    occurrence = ""
                    finding_type = FindingType.VULN

                fnd_id = compute_finding_id(
                    scanner=scanner_name,
                    repo=repo,
                    package=package,
                    version=version,
                    cve=cve_list,
                    file_path=file_path,
                    occurrence=occurrence,
                )

                metadata: Dict[str, Any] = {
                    "message": msg,
                    "rule_id": rule_id,
                    "rule_name": rule_info.get("name", ""),
                }
                if cwe_list:
                    metadata["cwe"] = cwe_list
                if snippet_text:
                    metadata["snippet"] = snippet_text
                if rule_info.get("helpUri"):
                    metadata["help_uri"] = str(rule_info["helpUri"])
                code_flows = _extract_code_flows(res)
                if code_flows:
                    metadata["code_flows"] = code_flows
                sarif_fixes = _extract_sarif_fixes(res)
                if sarif_fixes:
                    metadata["sarif_fixes"] = sarif_fixes

                finding = Finding(
                    id=fnd_id,
                    type=finding_type,
                    scanner=scanner_name,
                    repo=repo,
                    package=package,
                    version=version,
                    cve=cve_list,
                    severity=severity,
                    location=LocationInfo(file_path=file_path, line=start_line, dependency_path=dep_path),
                    fix_versions=fix_list,
                    raw_ref=f"{raw_ref}#{run_idx}/{res_idx}",
                    metadata=metadata,
                )
                findings.append(finding)

        logger.info("Parsed %d finding(s) from SARIF data", len(findings))
        return findings
