"""
src/vulnflow/agents/verifier.py
Agent that validates patches by triggering test runs, rescan diffs, and policy compliance rechecks.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from vulnflow.contracts.finding import Finding
from vulnflow.contracts.policy import PolicyStatus
from vulnflow.contracts.remediation_plan import RemediationPlan, VerificationResult
from vulnflow.mcp_servers.policy_server import policy_check
from vulnflow.mcp_servers.scan_server import scan_server

logger = logging.getLogger("vulnflow.agents.verifier")


class VerifierAgent:
    """
    Reasoning and verification agent ensuring that patches cleanly resolve targeted CVEs,
    introduce no new vulnerabilities, pass full tree policy rechecks, and pass all tests.
    Strict invariant: A failed verification is never reported as success.
    """

    def __init__(self) -> None:
        pass

    def verify_remediation(
        self,
        repo_path: str,
        plans: List[RemediationPlan],
        before_findings: List[Finding],
        test_results: Optional[List[Dict[str, Any]]] = None,
        after_finding_ids: Optional[List[str]] = None,
        ecosystem: str = "npm",
        scanner: str = "trivy",
        branch: str | None = None,
        *,
        baseline_scan: dict[str, Any] | None = None,
        findings_out: Optional[List[Dict[str, Any]]] = None,
    ) -> VerificationResult:
        """
        Verify that remediation resolved findings using scan_diff and manifest policy recheck.
        Strict invariant: A failed verify is never reported as success.
        """
        before_ids = {f.id for f in before_findings}
        target_ids = {finding_id for plan in plans for finding_id in plan.finding_ids} if plans else before_ids
        baseline_revision = None
        baseline_complete = True
        baseline_ids = target_ids
        if baseline_scan is not None:
            baseline_revision = baseline_scan.get("revision")
            baseline_complete = bool(
                baseline_scan.get("executed") and baseline_scan.get("complete") and baseline_revision
            )
            baseline_ids = {
                str(item["id"]) for item in baseline_scan.get("findings", [])
                if isinstance(item, dict) and item.get("id")
            }
        missing_targets = target_ids - (before_ids & baseline_ids)

        # 1. Execute a real, branch-specific rescan unless the caller supplied
        # explicit recorded scan evidence (used by deterministic contract tests).
        scan_complete = after_finding_ids is not None
        scan_error: str | None = None
        scan_revision: str | None = None
        scanned_dependencies: list[dict[str, str]] = []
        if after_finding_ids is None:
            finding_types = {
                finding.type.value
                if hasattr(finding.type, "value")
                else str(finding.type)
                for finding in before_findings
            }
            if baseline_scan and baseline_scan.get("dependency_targets"):
                finding_types.add("vuln")
            has_code_edits = any(
                getattr(p.action, "value", str(p.action)) == "code_fix"
                or any(
                    isinstance(ev, dict)
                    and ev.get("type") in {"code_refactor", "deterministic_codemod", "sast_code_fix", "supervisor_remediation"}
                    for ev in (p.evidence or [])
                )
                for p in plans
            )
            if has_code_edits:
                finding_types.add("sast")
            scan_result = scan_server.scan_verify(
                repo=repo_path,
                scanner=scanner,
                branch=branch,
                finding_types=sorted(finding_types),
            )
            scan_complete = bool(scan_result.get("executed") and scan_result.get("complete"))
            scan_error = scan_result.get("error")
            scan_revision = scan_result.get("revision")
            raw_scan_findings = [
                item
                for item in scan_result.get("findings", [])
                if isinstance(item, dict)
            ]
            if findings_out is not None:
                findings_out.extend(raw_scan_findings)
            after_ids = [
                str(item.get("id"))
                for item in raw_scan_findings
                if item.get("id")
            ]
            scanned_dependencies = [
                item
                for item in scan_result.get("dependencies", [])
                if isinstance(item, dict)
            ]
        else:
            after_ids = after_finding_ids
            raw_scan_findings = []
        remaining_ids = set(after_ids)

        # Match untouched SAST findings whose line numbers shifted due to edits earlier in the file.
        # Only non-targeted pre-existing findings with identical (file_path, rule_key) are paired 1:1;
        # newly introduced findings or extra occurrences still count in new_ids, and shifted unfixed
        # target findings still count in unresolved_targets.
        def _sast_key(item: Dict[str, Any]) -> tuple[str, str] | None:
            if str(item.get("type") or "").lower() != "sast":
                return None
            loc = item.get("location") if isinstance(item.get("location"), dict) else {}
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            fp = str(loc.get("file_path") or "").strip()
            rule = str(meta.get("rule_id") or item.get("package") or "").strip().lower()
            if not (fp or rule):
                return None
            return (fp, rule)

        baseline_items = (
            [item for item in baseline_scan.get("findings", []) if isinstance(item, dict) and item.get("id")]
            if baseline_scan is not None
            else [f.to_dict() for f in before_findings]
        )
        if scan_complete and raw_scan_findings:
            unmatched_target_by_key: Counter[tuple[str, str]] = Counter()
            for f_obj in before_findings:
                if f_obj.id in target_ids and f_obj.id not in remaining_ids:
                    f_dict = f_obj.to_dict()
                    sk = _sast_key(f_dict)
                    if sk is not None:
                        unmatched_target_by_key[sk] += 1

            unmatched_nontarget_baseline: dict[tuple[str, str], list[str]] = {}
            for b_item in baseline_items:
                bid = str(b_item.get("id") or "")
                if not bid or bid in target_ids or bid in remaining_ids:
                    continue
                sk = _sast_key(b_item)
                if sk is not None:
                    unmatched_nontarget_baseline.setdefault(sk, []).append(bid)

            remapped_remaining: set[str] = set()
            for a_item in raw_scan_findings:
                aid = str(a_item.get("id") or "")
                if not aid:
                    continue
                if aid in baseline_ids or aid in target_ids:
                    remapped_remaining.add(aid)
                    continue
                sk = _sast_key(a_item)
                if sk is not None and unmatched_nontarget_baseline.get(sk):
                    remapped_remaining.add(unmatched_nontarget_baseline[sk].pop(0))
                elif sk is not None and unmatched_target_by_key.get(sk, 0) > 0:
                    # Target finding shifted lines without actually being resolved.
                    unmatched_target_by_key[sk] -= 1
                    matched_tid = next(
                        (
                            f_obj.id
                            for f_obj in before_findings
                            if f_obj.id in target_ids
                            and f_obj.id not in remapped_remaining
                            and _sast_key(f_obj.to_dict()) == sk
                        ),
                        None,
                    )
                    remapped_remaining.add(matched_tid or aid)
                else:
                    remapped_remaining.add(aid)
            remaining_ids = remapped_remaining

        rescan_clean = scan_complete and not remaining_ids
        unresolved_targets = target_ids & remaining_ids
        resolved_ids = sorted(target_ids - missing_targets - remaining_ids) if scan_complete and baseline_complete else []
        new_ids = sorted(remaining_ids - baseline_ids) if scan_complete and baseline_complete else []

        # 2. Check sandboxed test and build outcomes
        test_results = test_results or []
        build_success = bool(test_results)
        tests_passed = bool(test_results)
        for t in test_results:
            if not t.get("build_clean", False):
                build_success = False
            if not t.get("passed", False) or t.get("verification_available") is False:
                tests_passed = False
        revisions_match = after_finding_ids is not None or (
            bool(scan_revision)
            and all(result.get("revision") == scan_revision for result in test_results)
        )

        # 3. Policy recheck on the modified manifest dependencies
        policy_recheck_passed = True
        if scanned_dependencies:
            for dependency in scanned_dependencies:
                pol = policy_check(
                    dependency.get("package", ""),
                    dependency.get("version", "latest"),
                    dependency.get("ecosystem", ecosystem),
                )
                if pol.get("status") in (
                    PolicyStatus.BANNED.value,
                    PolicyStatus.LICENSE_DENIED.value,
                ):
                    logger.warning(
                        "Policy recheck failed: package %s is %s",
                        dependency.get("package"),
                        pol.get("status"),
                    )
                    policy_recheck_passed = False
                    break
        elif after_finding_ids is not None:
            # Explicit scan evidence is primarily a test/replay facility. Preserve
            # the existing full-tree npm recheck for those callers.
            repo_p = Path(repo_path)
            pkg_json = repo_p / "package.json"
            try:
                if pkg_json.exists():
                    manifest_data = json.loads(pkg_json.read_text(encoding="utf-8"))
                    all_deps: dict[str, Any] = {}
                    for sec in ("dependencies", "devDependencies"):
                        if isinstance(manifest_data.get(sec), dict):
                            all_deps.update(manifest_data[sec])
                    for pkg_name, ver_spec in all_deps.items():
                        pol = policy_check(
                            f"npm:{pkg_name}",
                            str(ver_spec).lstrip("^~><="),
                            "npm",
                        )
                        if pol.get("status") in (
                            PolicyStatus.BANNED.value,
                            PolicyStatus.LICENSE_DENIED.value,
                        ):
                            policy_recheck_passed = False
                            break
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Could not read package.json for policy recheck: %s", exc)
                policy_recheck_passed = False

        # 4. Strict verification invariant:
        # Must have resolved all targets and introduced no findings relative to the base revision.
        # policy recheck must pass, and sandbox tests/build must pass.
        verified = (
            bool(target_ids)
            and scan_complete
            and baseline_complete
            and not missing_targets
            and not unresolved_targets
            and policy_recheck_passed
            and tests_passed
            and build_success
            and revisions_match
            and len(new_ids) == 0
        )

        details_parts = []
        if not scan_complete:
            details_parts.append(
                f"Post-fix scan did not complete: {scan_error or 'no scanner evidence'}"
            )
        if not baseline_complete:
            details_parts.append("Base revision scan did not complete")
        if not target_ids:
            details_parts.append("No approved findings were available for verification")
        if missing_targets and baseline_complete:
            details_parts.append(f"{len(missing_targets)} approved finding(s) missing from the baseline. Run a fresh scan and approve a new plan.")
        if scan_complete and unresolved_targets:
            details_parts.append(f"{len(unresolved_targets)} approved finding(s) still present")
        if new_ids:
            details_parts.append(f"{len(new_ids)} new finding(s) relative to the baseline")
        if not policy_recheck_passed:
            details_parts.append("Policy recheck failed on manifest")
        if not tests_passed or not build_success:
            details_parts.append("Sandbox build/test suite failed")
        if scan_complete and not revisions_match:
            details_parts.append("Build and scan evidence did not identify the same Git commit")
        if verified:
            details_parts.append(f"Resolved all {len(resolved_ids)} approved finding(s) with no new findings")
        preexisting = (remaining_ids & baseline_ids) - target_ids
        if scan_complete and baseline_complete and preexisting:
            details_parts.append(f"{len(preexisting)} unrelated pre-existing finding(s) remain")

        return VerificationResult(
            verified=verified,
            rescan_clean=rescan_clean,
            resolved_finding_ids=resolved_ids,
            new_finding_ids=new_ids,
            policy_recheck_passed=policy_recheck_passed,
            build_success=build_success,
            tests_passed=tests_passed,
            revision=scan_revision,
            scan_complete=scan_complete,
            baseline_revision=baseline_revision,
            remaining_finding_ids=sorted(remaining_ids) if scan_complete else None,
            details="; ".join(details_parts),
        )


# Global default instance
default_verifier_agent = VerifierAgent()
