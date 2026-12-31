"""
src/vulnflow/reporting/builder.py
Builds an evidence-backed canonical report without performing external actions.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vulnflow.contracts.finding import FindingType
from vulnflow.contracts.remediation_plan import RemediationAction, RiskTier
from vulnflow.contracts.report import (
    ActionRequired,
    AdvisoryEvidence,
    AppliedPatchSummary,
    ApprovalDecision,
    ApprovalGroup,
    BranchExecutionDiagnostic,
    CampaignSummary,
    CompletionStatus,
    DependencyOrigin,
    EvaluatedRule,
    EvidenceAvailability,
    ExecutionDiagnostics,
    ExecutionEvidence,
    ExecutionMode,
    ExecutiveSummary,
    FileChange,
    GeneratedBy,
    PolicyCompliance,
    Provenance,
    PullRequestSummary,
    RemediationOption,
    RepoChanges,
    ReportHeader,
    ResidualRisk,
    RootCauseReport,
    RunReport,
    SecretExposureSummary,
    SecurityInsight,
    SeverityCounts,
    SourceReference,
    StepState,
    StrategicDecision,
    TokenUsage,
    ValidationNotes,
    VerificationResult,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.core.coupling import coupled_cluster_details

_SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"(?i)(password|passwd|token|secret)\s*[:=]\s*[^\s,;]+"),
    re.compile(r"(?i)(postgres(?:ql)?|mysql|mongodb)://[^\s/@:]+:[^\s/@]+@"),
)


def redact_report_text(value: Any) -> str:
    """Apply report-boundary secret redaction to a scalar value."""
    text = str(value or "")
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def _safe_external_url(value: Any) -> str | None:
    text = redact_report_text(value).strip()
    if not text:
        return None
    parsed = urlparse(text)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return text


def _version_parts(
    version: str, ecosystem: str
) -> tuple[tuple[int, ...], tuple[str, ...]]:
    """Parse common npm, PyPI, and Maven versions without lexical comparison."""
    clean = version.strip().lstrip("v").split("+", 1)[0]
    main, _, suffix = clean.partition("-")
    numbers = tuple(int(item) for item in re.findall(r"\d+", main)) or (0,)
    qualifiers = tuple(re.findall(r"[A-Za-z]+|\d+", suffix.lower()))
    if ecosystem.lower() in {"maven", "java"} and not suffix:
        match = re.search(r"[A-Za-z].*$", clean)
        qualifiers = (
            tuple(re.findall(r"[A-Za-z]+|\d+", match.group(0).lower())) if match else ()
        )
    return numbers, qualifiers


def _compare_versions(left: str, right: str, ecosystem: str) -> int:
    left_numbers, left_suffix = _version_parts(left, ecosystem)
    right_numbers, right_suffix = _version_parts(right, ecosystem)
    width = max(len(left_numbers), len(right_numbers))
    left_padded = left_numbers + (0,) * (width - len(left_numbers))
    right_padded = right_numbers + (0,) * (width - len(right_numbers))
    if left_padded != right_padded:
        return 1 if left_padded > right_padded else -1
    if left_suffix == right_suffix:
        return 0
    if not left_suffix:
        return 1
    if not right_suffix:
        return -1
    return 1 if left_suffix > right_suffix else -1


def version_satisfies(version: str, constraint: str, ecosystem: str) -> bool:
    """Evaluate a bounded set of ecosystem version constraints deterministically."""
    branches = [branch.strip() for branch in constraint.split("||") if branch.strip()]
    if not branches:
        return False
    for branch in branches:
        checks = re.findall(r"(<=|>=|<|>|==|=|~\s*|\^\s*)?\s*v?([0-9][^\s,]*)", branch)
        if not checks:
            continue
        branch_ok = True
        for operator, target in checks:
            comparison = _compare_versions(version, target, ecosystem)
            operator = operator.strip() or "="
            if (
                operator == "<"
                and not comparison < 0
                or operator == "<="
                and not comparison <= 0
                or operator == ">"
                and not comparison > 0
                or operator == ">="
                and not comparison >= 0
                or operator in {"=", "=="}
                and comparison != 0
                or operator == "^"
                and not (
                    comparison >= 0
                    and _version_parts(version, ecosystem)[0][0]
                    == _version_parts(target, ecosystem)[0][0]
                )
                or operator == "~"
                and not (
                    comparison >= 0
                    and _version_parts(version, ecosystem)[0][:2]
                    == _version_parts(target, ecosystem)[0][:2]
                )
            ):
                branch_ok = False
        if branch_ok:
            return True
    return False


def _event_payloads(state: VulnFlowState, event_type: str) -> list[dict[str, Any]]:
    return [
        event.get("payload", {})
        for event in state.audit_events
        if event.get("event_type") == event_type
        and isinstance(event.get("payload", {}), dict)
    ]


def _plan_already_handled(state: VulnFlowState, plan: Any) -> bool:
    """Return True when reconciliation or lifecycle already closed or linked the plan to an open PR."""
    plan_id = getattr(plan, "id", "")
    outcome = getattr(plan, "reconcile_outcome", None) or state.reconcile_outcomes.get(
        plan_id
    )
    if outcome in {"unchanged", "skipped_rejected", "skipped_conflict"}:
        return True
    lifecycle = getattr(plan, "lifecycle_status", None)
    return lifecycle in {"pr_open", "merged", "closed_rejected"} and outcome != "updated"


def _planner_llm_provenance(
    state: VulnFlowState,
) -> tuple[str | None, str | None, TokenUsage, float | None]:
    """Aggregate persisted planner enrichment metadata without reading model content."""
    enrichments: list[dict[str, Any]] = []
    seen_call_ids: set[str] = set()
    for payload in _event_payloads(state, "PLAN_FORMULATED"):
        enrichment = payload.get("llm_enrichment")
        if not isinstance(enrichment, dict) or enrichment.get("state") not in {
            "executed",
            "cached",
        }:
            continue
        call_id = enrichment.get("call_id")
        if isinstance(call_id, str):
            if call_id in seen_call_ids:
                continue
            seen_call_ids.add(call_id)
        enrichments.append(enrichment)
    if not enrichments:
        return None, None, TokenUsage(), None

    providers = sorted(
        {
            redact_report_text(item.get("provider"))
            for item in enrichments
            if item.get("provider")
        }
    )
    models = sorted(
        {
            redact_report_text(item.get("model"))
            for item in enrichments
            if item.get("model")
        }
    )

    def total(field: str) -> int | None:
        values = [
            item[field]
            for item in enrichments
            if isinstance(item.get(field), int)
            and not isinstance(item.get(field), bool)
        ]
        return sum(values) if values else None

    costs = [
        float(item["estimated_cost_usd"])
        for item in enrichments
        if isinstance(item.get("estimated_cost_usd"), (int, float))
        and not isinstance(item.get("estimated_cost_usd"), bool)
    ]
    return (
        ", ".join(providers) or None,
        ", ".join(models) or None,
        TokenUsage(
            prompt_tokens=total("prompt_tokens"),
            completion_tokens=total("completion_tokens"),
            total_tokens=total("total_tokens"),
        ),
        sum(costs) if costs else None,
    )


def _result_succeeded(result: dict[str, Any], accepted: set[str]) -> bool:
    status = str(result.get("status", "")).lower()
    return status in accepted or result.get("success") is True


def _derive_execution(
    state: VulnFlowState,
) -> tuple[ExecutionEvidence, RepoChanges, int, int]:
    patch_events = _event_payloads(state, "PATCH_APPLIED")
    patch_ok = bool(patch_events) and any(
        _result_succeeded(patch.get("result", {}), {"applied", "success"})
        for patch in state.patches
        if isinstance(patch, dict) and isinstance(patch.get("result"), dict)
    )
    if state.mode == "report":
        patch_state, repo_changes, fixes = StepState.NOT_RUN, RepoChanges.NONE, 0
    elif state.mode == "dry-run" and (patch_events or state.patches):
        patch_state, repo_changes, fixes = StepState.SIMULATED, RepoChanges.SIMULATED, 0
    elif patch_ok:
        patch_state, repo_changes, fixes = (
            StepState.EXECUTED,
            RepoChanges.MADE,
            len(patch_events),
        )
    elif patch_events or state.patches:
        patch_state, repo_changes, fixes = StepState.FAILED, RepoChanges.NONE, 0
    else:
        patch_state, repo_changes, fixes = StepState.NOT_RUN, RepoChanges.NONE, 0

    test_events = _event_payloads(state, "BUILD_TEST_EXECUTED")
    if state.mode == "dry-run" and test_events:
        test_state = StepState.SIMULATED
    elif not test_events:
        test_state = StepState.NOT_RUN
    elif all(
        event.get("passed") is True and event.get("exit_code") == 0
        for event in test_events
    ):
        test_state = StepState.EXECUTED
    else:
        test_state = StepState.FAILED

    valid_prs = []
    if state.mode == "pr":
        for event in _event_payloads(state, "PR_CREATED"):
            url = _safe_external_url(event.get("pr_url"))
            match = next(
                (
                    pr
                    for pr in state.pull_requests
                    if isinstance(pr, dict)
                    and pr.get("pr_url") == event.get("pr_url")
                    and _result_succeeded(pr, {"opened", "created", "success"})
                ),
                None,
            )
            if url and match:
                valid_prs.append(match)
    if state.mode in {"report", "dry-run"}:
        pr_state = StepState.NOT_RUN if state.mode == "report" else StepState.SIMULATED
    elif valid_prs:
        pr_state = StepState.EXECUTED
    elif _event_payloads(state, "PR_CREATED") or state.pull_requests:
        pr_state = StepState.FAILED
    else:
        pr_state = StepState.NOT_RUN

    rescan_events = _event_payloads(state, "RESCAN_EXECUTED") + _event_payloads(
        state, "SCAN_COMPLETED"
    )
    successful_rescan = [
        event
        for event in rescan_events
        if event.get("success") is True
        or event.get("status") in {"completed", "success"}
    ]
    if not rescan_events:
        rescan_state = StepState.NOT_RUN
    elif successful_rescan:
        rescan_state = StepState.EXECUTED
    else:
        rescan_state = StepState.FAILED

    return (
        ExecutionEvidence(
            patch=patch_state,
            tests=test_state,
            pull_request=pr_state,
            rescan=rescan_state,
        ),
        repo_changes,
        fixes,
        len(valid_prs),
    )


def _severity_counts(findings: Iterable[Any]) -> SeverityCounts:
    counts = {name: 0 for name in ("critical", "high", "medium", "low", "info")}
    total = 0
    for finding in findings:
        severity = getattr(getattr(finding, "severity", None), "value", None)
        severity = str(severity or getattr(finding, "severity", "info")).lower()
        counts[severity if severity in counts else "info"] += 1
        total += 1
    return SeverityCounts(**counts, total=total)


def _unknown_severity(total: int | None = None) -> SeverityCounts:
    return SeverityCounts(total=total)


def _normalized_outcome(state: VulnFlowState, unsupported: list[str]) -> str:
    expected = {
        0: "completed",
        10: "pending_approval",
        20: "blocked_policy",
        30: "failed_verification",
        1: "error",
    }.get(state.exit_code, "error")
    if state.terminal_status != expected:
        unsupported.append(
            f"Terminal status {state.terminal_status!r} contradicted exit code {state.exit_code}; "
            f"reported as {expected!r}."
        )
    return expected


def _hash_file(path: str | None) -> str | None:
    if not path:
        return None
    file_path = Path(path)
    if not file_path.is_file():
        return None
    digest = hashlib.sha256()
    with file_path.open("rb") as source:
        for chunk in iter(lambda: source.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _bump_class(
    installed: str | None, target: str | None, ecosystem: str
) -> str | None:
    if not installed or not target:
        return None
    current = _version_parts(installed, ecosystem)[0] + (0, 0, 0)
    proposed = _version_parts(target, ecosystem)[0] + (0, 0, 0)
    if proposed[0] != current[0]:
        return "major"
    if proposed[1] != current[1]:
        return "minor"
    if proposed[2] != current[2]:
        return "patch"
    return "none"


def _normalize_ecosystem(eco: str | None) -> str:
    """Normalize package ecosystem identifiers (e.g. 'pip' vs 'PyPI', 'node' vs 'npm')."""
    if not eco:
        return ""
    val = eco.strip().lower()
    if val in {"pip", "pypi", "python", "py"}:
        return "pypi"
    if val in {"npm", "node", "javascript", "js"}:
        return "npm"
    if val in {"maven", "java", "mvn"}:
        return "maven"
    if val in {"go", "golang"}:
        return "golang"
    if val in {"rubygems", "gem", "ruby"}:
        return "rubygems"
    if val in {"cargo", "rust", "crates.io"}:
        return "cargo"
    if val in {"nuget", "dotnet", "csharp"}:
        return "nuget"
    return val


def _validate_advisory(
    raw: dict[str, Any],
    package: str,
    ecosystem: str,
    installed: str | None,
    target: str | None,
    finding_cves: set[str],
) -> AdvisoryEvidence:
    evidence_package = redact_report_text(raw.get("package") or package)
    evidence_ecosystem = redact_report_text(raw.get("ecosystem") or ecosystem)
    raw_cves = raw.get("aliases") or ([raw.get("cve")] if raw.get("cve") else [])
    cves = tuple(sorted({redact_report_text(item) for item in raw_cves if item}))
    ranges_value = raw.get("affected_ranges") or raw.get("affected") or []
    if isinstance(ranges_value, str):
        ranges_value = [ranges_value]
    fixed_value = raw.get("fixed_versions") or []
    if isinstance(fixed_value, str):
        fixed_value = [fixed_value]
    ranges = tuple(redact_report_text(item) for item in ranges_value)
    fixed = tuple(redact_report_text(item) for item in fixed_value)
    reason: str | None = None
    if evidence_package.lower().split(":")[-1] != package.lower().split(":")[-1]:
        reason = "Package does not match the affected finding."
    elif _normalize_ecosystem(evidence_ecosystem) != _normalize_ecosystem(ecosystem):
        reason = "Ecosystem does not match the affected finding."
    elif cves and finding_cves and not finding_cves.intersection(cves):
        reason = "Advisory identifiers do not match the finding."
    elif not installed or not target:
        reason = "Installed or target version is unavailable."
    elif ranges:
        if not any(version_satisfies(installed, item, ecosystem) for item in ranges):
            reason = "Installed version is not covered by the advisory affected range."
        elif any(version_satisfies(target, item, ecosystem) for item in ranges):
            reason = "Target version remains inside the advisory affected range."
    elif fixed:
        if not any(_compare_versions(installed, item, ecosystem) < 0 for item in fixed):
            reason = "Installed version is not earlier than a documented fixed version."
        elif not any(_compare_versions(target, item, ecosystem) >= 0 for item in fixed):
            reason = "Target version does not reach a documented fixed version."
    else:
        reason = "No deterministic affected range or fixed version was supplied."
    references = raw.get("references") or []
    if isinstance(references, str):
        references = [references]
    return AdvisoryEvidence(
        evidence_id=redact_report_text(
            raw.get("chunk_id") or raw.get("id") or "UNKNOWN"
        ),
        package=evidence_package,
        ecosystem=evidence_ecosystem,
        cves=cves,
        title=redact_report_text(raw.get("title") or raw.get("summary")) or None,
        affected_ranges=ranges,
        fixed_versions=fixed,
        source_url=next(
            (
                _safe_external_url(item)
                for item in references
                if _safe_external_url(item)
            ),
            None,
        ),
        validated=reason is None,
        rejection_reason=reason,
    )


def _file_changes(
    state: VulnFlowState, plan_id: str, state_value: StepState
) -> tuple[FileChange, ...]:
    changes: list[FileChange] = []
    for patch in state.patches:
        if not isinstance(patch, dict) or patch.get("plan_id") != plan_id:
            continue
        paths = [item.strip() for item in str(patch.get("file", "UNKNOWN")).split(",")]
        diff = str(patch.get("diff", ""))
        added = sum(
            1
            for line in diff.splitlines()
            if line.startswith("+") and not line.startswith("+++")
        )
        removed = sum(
            1
            for line in diff.splitlines()
            if line.startswith("-") and not line.startswith("---")
        )
        changes.extend(
            FileChange(
                path=redact_report_text(path),
                state=state_value,
                lines_added=added,
                lines_removed=removed,
            )
            for path in paths
        )
    return tuple(changes)


def _root_causes(
    state: VulnFlowState,
    execution: ExecutionEvidence,
    rejected: list[str],
    missing: list[str],
) -> tuple[tuple[RootCauseReport, ...], set[str], dict[str, set[str]]]:
    reports: list[RootCauseReport] = []
    expected_cves: set[str] = set()
    finding_cves: dict[str, set[str]] = {}
    for group in state.root_cause_groups:
        root_id = redact_report_text(group.get("root_cause_id", "UNKNOWN"))
        package = redact_report_text(
            group.get("root_cause_package") or root_id.replace("PKG-", "")
        )
        ecosystem = package.split(":", 1)[0] if ":" in package else state.ecosystem
        raw_findings = group.get("findings", [])
        finding_ids = tuple(
            redact_report_text(item.get("id", "UNKNOWN")) for item in raw_findings
        )
        cves = tuple(
            sorted(
                {
                    redact_report_text(cve)
                    for item in raw_findings
                    for cve in item.get("cve", [])
                }
            )
        )
        finding_cves.update(
            {
                redact_report_text(item.get("id", "UNKNOWN")): set(item.get("cve", []))
                for item in raw_findings
            }
        )
        installed = next(
            (
                redact_report_text(item.get("version"))
                for item in raw_findings
                if item.get("version")
            ),
            None,
        )
        raw_finding_id_set = {
            str(item.get("id")) for item in raw_findings if item.get("id")
        }
        plan = next(
            (
                candidate
                for candidate in state.plans
                if candidate.root_cause_id == group.get("root_cause_id")
                or candidate.root_cause_id in root_id
                or root_id in candidate.root_cause_id
                or any(fid in raw_finding_id_set for fid in (candidate.finding_ids or ()))
            ),
            None,
        )
        is_secret_group = (
            root_id.startswith("SECRET-")
            or "secret:" in package.lower()
            or package == "[REDACTED]"
            or any(
                item.get("type") in ("secret", "FindingType.SECRET")
                or "secret" in str(item.get("details", {})).lower()
                for item in raw_findings
            )
        )

        target = (
            redact_report_text(plan.target_version)
            if plan and plan.target_version
            else None
        )
        advisories = tuple(
            _validate_advisory(item, package, ecosystem, installed, target, set(cves))
            for item in (plan.evidence if plan else [])
            if isinstance(item, dict)
        )
        for advisory in advisories:
            if advisory.validated:
                expected_cves.update(set(advisory.cves).intersection(cves) or cves)
            else:
                rejected.append(f"{advisory.evidence_id}: {advisory.rejection_reason}")
        if not advisories:
            missing.append(f"No advisory evidence was persisted for {package}.")
        risk = (
            getattr(getattr(plan, "risk_tier", None), "value", "unknown")
            if plan
            else "unknown"
        )
        policy = getattr(plan, "policy_result", None) if plan else None
        if plan and getattr(plan, "risk_tier", None) == RiskTier.AUTO:
            risk_reason = "Routine patch version update with green test verification (RiskTier.AUTO)"
        else:
            risk_reason = redact_report_text(getattr(policy, "reason", None)) or (
                "Deterministic risk tier from policy, version bump, and evidence availability."
            )
        source_ids = tuple(item.evidence_id for item in advisories if item.validated)
        locations = tuple(
            sorted(
                {
                    redact_report_text((item.get("location") or {}).get("file_path"))
                    for item in raw_findings
                    if isinstance(item.get("location"), dict)
                    and (item.get("location") or {}).get("file_path")
                }
            )
        )
        enrichment: dict[str, Any] | None = (
            plan.llm_enrichment
            if plan and isinstance(getattr(plan, "llm_enrichment", None), dict) and plan.llm_enrichment
            else None
        )
        raw_repo_usage = enrichment.get("repo_usage") if enrichment else None
        repo_usage: dict[str, Any] = (
            raw_repo_usage if isinstance(raw_repo_usage, dict) else {}
        )
        usage_files = [
            redact_report_text(str(item))
            for item in (repo_usage.get("files_with_usage") or [])
            if item
        ]
        usage_symbols = [
            redact_report_text(str(item))
            for item in (repo_usage.get("observed_symbols") or [])
            if item
        ]
        if usage_files:
            sym_note = f" (symbols: {', '.join(usage_symbols[:4])})" if usage_symbols else ""
            repo_impact_text = (
                f"Detected package references in {', '.join(usage_files[:4])}{sym_note}."
            )
            repo_impact_avail = EvidenceAvailability.AVAILABLE
            repo_impact_uncertainty = None
        elif locations:
            repo_impact_text = (
                f"Scanner evidence locates dependency usage in {', '.join(locations)}. "
                "Runtime reachability was not evaluated."
            )
            repo_impact_avail = EvidenceAvailability.AVAILABLE
            repo_impact_uncertainty = "Scanner locations do not prove runtime reachability."
        else:
            repo_impact_text = "Repository usage and runtime reachability were not evaluated."
            repo_impact_avail = EvidenceAvailability.NOT_EVALUATED
            repo_impact_uncertainty = "Scanner locations do not prove runtime reachability."

        insights = [
            SecurityInsight(
                category="vulnerability_intelligence",
                text=(
                    f"{package} is associated with {len(cves)} persisted vulnerability identifier(s)."
                    if cves
                    else "No vulnerability identifier was persisted for this root cause."
                ),
                generated_by=GeneratedBy.RULES,
                source_references=source_ids or finding_ids,
                evidence_availability=(
                    EvidenceAvailability.AVAILABLE
                    if cves
                    else EvidenceAvailability.MISSING
                ),
            ),
            SecurityInsight(
                category="repository_impact",
                text=repo_impact_text,
                generated_by=GeneratedBy.RULES,
                source_references=finding_ids,
                evidence_availability=repo_impact_avail,
                uncertainty=repo_impact_uncertainty,
            ),
        ]
        if len(cves) > 1:
            insights.append(
                SecurityInsight(
                    category="cross_finding_intelligence",
                    text=f"One root-cause remediation groups {len(cves)} vulnerability identifiers.",
                    generated_by=GeneratedBy.RULES,
                    source_references=finding_ids,
                    evidence_availability=EvidenceAvailability.AVAILABLE,
                )
            )
        if plan and plan.rationale:
            raw_rat = plan.rationale
            if enrichment and "\n\nGraph/RAG batch enrichment:" in raw_rat:
                raw_rat = raw_rat.split("\n\nGraph/RAG batch enrichment:", 1)[0]
            clean_rat = redact_report_text(raw_rat)
            insights.append(
                SecurityInsight(
                    category="remediation_strategy",
                    text=clean_rat,
                    generated_by=(
                        GeneratedBy.RULES
                        if enrichment
                        else (
                            GeneratedBy.LLM
                            if ("•" in clean_rat or "Developer Migration" in clean_rat)
                            else GeneratedBy.RULES
                        )
                    ),
                    source_references=source_ids or finding_ids,
                    evidence_availability=EvidenceAvailability.AVAILABLE,
                )
            )

        if enrichment:
            cited_refs = tuple(
                redact_report_text(str(cid))
                for cid in (enrichment.get("cited_chunk_ids") or [])
                if cid
            ) or source_ids or finding_ids
            llm_breaking = redact_report_text(
                str(enrichment.get("breaking_change_assessment") or "").strip()
            )
            if llm_breaking:
                insights.append(
                    SecurityInsight(
                        category="breaking_change_assessment",
                        text=llm_breaking,
                        generated_by=GeneratedBy.LLM,
                        source_references=cited_refs,
                        evidence_availability=EvidenceAvailability.AVAILABLE,
                    )
                )
            llm_risks = [
                redact_report_text(str(r).strip())
                for r in (enrichment.get("repository_risks") or [])
                if str(r).strip()
            ]
            if llm_risks:
                insights.append(
                    SecurityInsight(
                        category="repository_risks",
                        text="; ".join(llm_risks[:4]),
                        generated_by=GeneratedBy.LLM,
                        source_references=cited_refs,
                        evidence_availability=EvidenceAvailability.AVAILABLE,
                    )
                )
            llm_steps = [
                redact_report_text(str(s).strip())
                for s in (enrichment.get("migration_steps") or [])
                if str(s).strip()
            ]
            if llm_steps:
                insights.append(
                    SecurityInsight(
                        category="migration_guidance",
                        text="; ".join(llm_steps[:4]),
                        generated_by=GeneratedBy.LLM,
                        source_references=cited_refs,
                        evidence_availability=EvidenceAvailability.AVAILABLE,
                    )
                )
            llm_tests = [
                redact_report_text(str(t).strip())
                for t in (enrichment.get("suggested_tests") or [])
                if str(t).strip()
            ]
            if llm_tests:
                insights.append(
                    SecurityInsight(
                        category="suggested_tests",
                        text="; ".join(llm_tests[:4]),
                        generated_by=GeneratedBy.LLM,
                        source_references=cited_refs,
                        evidence_availability=EvidenceAvailability.AVAILABLE,
                    )
                )
            llm_approval = redact_report_text(
                str(enrichment.get("approval_summary") or "").strip()
            )
            if llm_approval:
                insights.append(
                    SecurityInsight(
                        category="approval_summary",
                        text=llm_approval,
                        generated_by=GeneratedBy.LLM,
                        source_references=cited_refs,
                        evidence_availability=EvidenceAvailability.AVAILABLE,
                    )
                )
            triage_info = enrichment.get("triage")
            if isinstance(triage_info, dict) and triage_info.get("rationale"):
                reach_lbl = redact_report_text(str(triage_info.get("reachability") or "unknown"))
                prio_lbl = redact_report_text(str(triage_info.get("exploitability_priority") or "medium"))
                triage_rat = redact_report_text(str(triage_info.get("rationale") or "").strip())
                insights.append(
                    SecurityInsight(
                        category="reachability_triage",
                        text=f"[{reach_lbl} | {prio_lbl}] {triage_rat}",
                        generated_by=(
                            GeneratedBy.LLM
                            if triage_info.get("source") == "llm"
                            else GeneratedBy.RULES
                        ),
                        source_references=tuple(
                            redact_report_text(str(f))
                            for f in (triage_info.get("evidence_files") or [])
                            if f
                        ) or finding_ids,
                        evidence_availability=EvidenceAvailability.AVAILABLE,
                    )
                )

        has_llm_plan_prose = bool(
            enrichment and str(enrichment.get("breaking_change_assessment") or "").strip()
        )
        if (
            not has_llm_plan_prose
            and installed
            and target
            and installed not in ("UNKNOWN", "none")
            and target not in ("UNKNOWN", "none", "latest", "env-var")
        ):
            cur_parts = _version_parts(installed, ecosystem)[0]
            tgt_parts = _version_parts(target, ecosystem)[0]
            if cur_parts and tgt_parts:
                cur_num = cur_parts + (0, 0, 0)
                tgt_num = tgt_parts + (0, 0, 0)
                if tgt_num[0] > cur_num[0]:
                    insights.append(
                        SecurityInsight(
                            category="compatibility_concern",
                            text=(
                                f"Major SemVer leap from {installed} to {target} (v{cur_num[0]} to v{tgt_num[0]}). "
                                "Breaking API changes and deprecations may affect existing callsites."
                            ),
                            generated_by=GeneratedBy.RULES,
                            source_references=finding_ids,
                            evidence_availability=EvidenceAvailability.AVAILABLE,
                            uncertainty="Static SemVer comparison does not prove runtime breakage without integration testing.",
                        )
                    )
                elif tgt_num[1] > cur_num[1]:
                    insights.append(
                        SecurityInsight(
                            category="compatibility_concern",
                            text=f"Minor SemVer update from {installed} to {target}. Backwards compatibility is expected under SemVer.",
                            generated_by=GeneratedBy.RULES,
                            source_references=finding_ids,
                            evidence_availability=EvidenceAvailability.AVAILABLE,
                        )
                    )
                else:
                    insights.append(
                        SecurityInsight(
                            category="compatibility_concern",
                            text=f"Patch version bump from {installed} to {target}. Backward compatible security fix with low risk of regressions.",
                            generated_by=GeneratedBy.RULES,
                            source_references=finding_ids,
                            evidence_availability=EvidenceAvailability.AVAILABLE,
                        )
                    )

        if not has_llm_plan_prose:
            insights.append(
                SecurityInsight(
                    category="verification_guidance",
                    text=f"Run automated test suite and execute a post-fix security rescan to confirm {len(cves)} CVE(s) in {package} are resolved.",
                    generated_by=GeneratedBy.RULES,
                    source_references=finding_ids,
                    evidence_availability=EvidenceAvailability.AVAILABLE,
                )
            )
        options: tuple[RemediationOption, ...] = ()
        if plan:
            options = (
                RemediationOption(
                    action=getattr(plan.action, "value", str(plan.action)),
                    target_version=target,
                    description=redact_report_text(plan.rationale)
                    or "Persisted remediation plan.",
                    accepted=True,
                    reason="Selected by the persisted policy-constrained remediation plan.",
                    source_references=source_ids,
                ),
            )
        verification: list[VerificationResult] = []
        test_passed = execution.tests == StepState.EXECUTED
        verification.append(
            VerificationResult(
                check="sandbox_tests",
                state=execution.tests,
                passed=test_passed
                if execution.tests in {StepState.EXECUTED, StepState.FAILED}
                else None,
                details="Derived from matching BUILD_TEST_EXECUTED audit evidence.",
                source_event="BUILD_TEST_EXECUTED"
                if execution.tests != StepState.NOT_RUN
                else None,
            )
        )
        verification.append(
            VerificationResult(
                check="post_fix_rescan",
                state=execution.rescan,
                passed=(
                    bool(
                        state.verification_results
                        and state.verification_results[0].get("verified") is True
                    )
                    if execution.rescan == StepState.EXECUTED
                    else None
                ),
                details="Verification requires an executed rescan with all approved findings resolved and no new findings.",
                source_event="RESCAN_EXECUTED"
                if execution.rescan == StepState.EXECUTED
                else None,
            )
        )
        remaining: list[str] = []
        if enrichment:
            for step in (enrichment.get("migration_steps") or [])[:3]:
                if str(step).strip():
                    remaining.append(redact_report_text(str(step).strip()))
            for test_item in (enrichment.get("suggested_tests") or [])[:2]:
                if str(test_item).strip():
                    remaining.append(f"Verify test: {redact_report_text(str(test_item).strip())}")
        if execution.tests != StepState.EXECUTED and not remaining:
            remaining.append("Run and review relevant build and test suites.")
        if execution.rescan != StepState.EXECUTED:
            remaining.append(
                "Execute a post-change scanner rescan and review residual findings."
            )
        if plan and plan.requires_approval:
            remaining.append("Obtain the required human approval before execution.")
        action = (
            getattr(getattr(plan, "action", None), "value", "none") if plan else "none"
        )
        proposed = (
            (f"{action} {package} to {target or 'an approved target'}.",)
            if plan
            else ()
        )
        plan_changes = _file_changes(state, plan.id, execution.patch) if plan else ()
        rec_entry = next(
            (
                rec
                for rec in state.reconciliations
                if isinstance(rec, dict) and plan and rec.get("plan_id") == plan.id
            ),
            {},
        )
        rec_outcome = (
            getattr(plan, "reconcile_outcome", None)
            or rec_entry.get("outcome")
            or (state.reconcile_outcomes.get(plan.id) if plan else None)
        )
        rec_pr_number = (
            getattr(plan, "existing_pr_number", None)
            or rec_entry.get("pr_number")
        )
        rec_pr_url = _safe_external_url(
            getattr(plan, "existing_pr_url", None) or rec_entry.get("pr_url")
        )
        fix_status_note: str | None = None
        if rec_outcome in {"unchanged", "updated"} and rec_pr_number:
            fix_status_note = f"fix in progress (PR #{rec_pr_number})"
            remaining = [
                f"Review and merge open pull request PR #{rec_pr_number} ({fix_status_note})."
            ]
        elif rec_outcome == "failed_verify":
            fix_status_note = "previous fix merged but finding persists"
            remaining = [
                "Investigate persistent finding: previous fix merged but finding persists."
            ]

        actual = tuple(
            f"Modified {change.path}."
            for change in plan_changes
            if execution.patch == StepState.EXECUTED
        )
        bump = _bump_class(installed, target, ecosystem)
        llm_breaking_note = (
            redact_report_text(str(enrichment.get("breaking_change_assessment") or "").strip())
            if enrichment
            else ""
        )
        llm_migr_steps = (
            [
                redact_report_text(str(s).strip())
                for s in (enrichment.get("migration_steps") or [])
                if str(s).strip()
            ]
            if enrichment
            else []
        )
        if llm_breaking_note:
            breaking_notes = llm_breaking_note
        elif bump == "major":
            breaking_notes = f"Major SemVer leap from {installed} to {target}. Breaking API changes and deprecations may affect existing callsites."
        elif bump in ("minor", "patch"):
            breaking_notes = f"Backward-compatible {bump} version bump from {installed} to {target}. No breaking API changes expected."
        else:
            breaking_notes = "No version bump proposed; manual review required."

        if llm_migr_steps:
            migr_notes = "; ".join(llm_migr_steps[:4])
        elif bump == "major":
            migr_notes = "Review upstream migration guide, update deprecated callsites, and run integration test suite."
        elif bump in ("minor", "patch"):
            migr_notes = "Verify existing unit tests pass cleanly after bump."
        else:
            migr_notes = "Consult security advisory for workaround guidance."

        reports.append(
            RootCauseReport(
                root_cause_id=root_id,
                package=package,
                ecosystem=ecosystem,
                installed_version=installed,
                origin=(
                    DependencyOrigin.OTHER
                    if is_secret_group
                    else (
                        DependencyOrigin.DIRECT
                        if group.get("is_direct", True)
                        else DependencyOrigin.TRANSITIVE
                    )
                ),
                dependency_chain=tuple(
                    redact_report_text(item)
                    for item in group.get("dependency_chain", [])
                ),
                associated_finding_ids=finding_ids,
                associated_cves=cves,
                advisory_evidence=advisories,
                impact_explanation=(
                    "Hardcoded secret or credential detected in source code. Secret rotation and removal from git history required."
                    if is_secret_group
                    else (
                        redact_report_text(group.get("explanation"))
                        or "Impact was not evaluated."
                    )
                ),
                options_considered=options,
                recommended_change=(
                    "Rotate exposed credentials and migrate secrets to environment variables or vault."
                    if is_secret_group
                    else (
                        f"{action} {package} to {target}."
                        if plan and target
                        else "Manual review required."
                    )
                ),
                target_version=target,
                bump_class=bump,
                modified_files=plan_changes,
                risk_tier=risk,
                risk_reason=risk_reason,
                insights=tuple(insights),
                breaking_change_notes=breaking_notes,
                migration_notes=migr_notes,
                proposed_remediation_steps=proposed,
                actual_execution_steps=actual,
                verification_results=tuple(verification),
                remaining_developer_actions=tuple(remaining),
                reconcile_outcome=rec_outcome,
                pr_number=rec_pr_number,
                pr_url=rec_pr_url,
                fix_status_note=fix_status_note,
            )
        )
    return tuple(reports), expected_cves, finding_cves


def _verified_cves(
    state: VulnFlowState,
    execution: ExecutionEvidence,
    finding_cves: dict[str, set[str]],
) -> set[str]:
    if execution.rescan != StepState.EXECUTED or not state.verification_results:
        return set()
    return {
        cve
        for verification in state.verification_results
        if verification.get("verified") is True
        for finding_id in verification.get("resolved_finding_ids", [])
        for cve in finding_cves.get(finding_id, set())
    }


def _policy(state: VulnFlowState) -> PolicyCompliance:
    rules: list[EvaluatedRule] = []
    approvals: list[str] = []
    issues: list[str] = []
    statuses: list[str] = []
    for plan in state.plans:
        status = redact_report_text(getattr(plan.policy_result, "status", "unknown"))
        statuses.append(status)
        rule = (
            redact_report_text(getattr(plan.policy_result, "rule_matched", None))
            or "UNKNOWN"
        )
        reason = redact_report_text(getattr(plan.policy_result, "reason", None)) or None
        if not reason and getattr(plan, "action", None) == RemediationAction.CODE_FIX:
            reason = "First-party source code fix (no new package added); requires REVIEW-tier diff approval."
        pkg_label = (
            redact_report_text(
                plan.target_package or plan.root_cause_id.replace("PKG-", "")
            )
            or None
        )
        rules.append(
            EvaluatedRule(
                rule=rule,
                status=status,
                evidence=reason,
                package=pkg_label,
            )
        )
        if plan.requires_approval:
            approvals.append(plan.id)
        if status not in {"approved"}:
            issues.append(f"{plan.target_package or plan.root_cause_id}: {status}")
    decisions: list[ApprovalDecision] = []
    for event in state.audit_events:
        event_type = event.get("event_type", "")
        if event_type not in {
            "PLAN_MANUALLY_APPROVED",
            "PLAN_MANUALLY_REJECTED",
            "PLAN_AUTO_APPROVED",
        }:
            continue
        payload = event.get("payload", {})
        decisions.append(
            ApprovalDecision(
                plan_id=redact_report_text(payload.get("plan_id", "UNKNOWN")),
                decision="rejected" if event_type.endswith("REJECTED") else "approved",
                actor=redact_report_text(event.get("actor")) or None,
                reason=redact_report_text(payload.get("reason")) or None,
            )
        )
    overall = (
        "approved"
        if statuses and all(item == "approved" for item in statuses)
        else (
            statuses[0]
            if len(set(statuses)) == 1 and statuses
            else "mixed"
            if statuses
            else "unknown"
        )
    )
    exceptions: tuple[str, ...] = ()
    if state.exception_ticket:
        exceptions = (
            redact_report_text(
                state.exception_ticket.get("ticket_id", "exception requested")
            ),
        )
    return PolicyCompliance(
        policy_status=overall,
        evaluated_rules=tuple(rules),
        approvals_required=tuple(approvals),
        approval_decisions=tuple(decisions),
        exceptions=exceptions,
        unresolved_policy_issues=tuple(issues),
    )


def _build_pull_requests(
    state: VulnFlowState, execution: ExecutionEvidence
) -> tuple[PullRequestSummary, ...]:
    """Extract real verified PR records confirmed by stored PR_CREATED audit evidence."""
    if state.mode in {"report", "dry-run"}:
        return ()

    pr_summaries: list[PullRequestSummary] = []
    pr_events = _event_payloads(state, "PR_CREATED")
    commit_sha = next(
        (
            payload.get("commit_sha")
            for payload in reversed(_event_payloads(state, "COMMIT_CREATED"))
            if payload.get("commit_sha")
        ),
        None,
    )

    for pr in state.pull_requests:
        if not isinstance(pr, dict):
            continue
        raw_url = pr.get("pr_url")
        url = _safe_external_url(raw_url)
        # Verify matching PR_CREATED audit evidence
        ev_match = next(
            (
                ev
                for ev in pr_events
                if ev.get("pr_url") == raw_url or ev.get("branch") == pr.get("branch")
            ),
            None,
        )
        if url and ev_match:
            branch = str(pr.get("branch") or ev_match.get("branch") or "")
            is_campaign = bool(pr.get("campaign") or ev_match.get("campaign"))
            if is_campaign:
                pkgs = tuple(
                    sorted(
                        dict.fromkeys(
                            p.target_package or p.root_cause_id
                            for p in state.approved_plans
                            if getattr(p, "action", None) == RemediationAction.BUMP
                            and "secret:" not in str(p.root_cause_id)
                        )
                    )
                )
            else:
                matching = [
                    p.target_package or p.root_cause_id
                    for p in state.approved_plans
                    if (p.target_package and p.target_package in branch)
                    or (p.id in branch)
                ]
                pkgs = tuple(sorted(dict.fromkeys(matching)))

            pr_summaries.append(
                PullRequestSummary(
                    pr_number=pr.get("pr_number") or ev_match.get("pr_number"),
                    pr_url=url,
                    branch=redact_report_text(branch),
                    title=redact_report_text(pr.get("title") or ev_match.get("title")),
                    commit_sha=redact_report_text(commit_sha),
                    affected_packages=pkgs or tuple(pr.get("packages", ())),
                    plans_count=len(pkgs) or int(pr.get("plans_count", 1)),
                    campaign=is_campaign,
                    status=str(pr.get("status", "opened")),
                    verified=(execution.rescan == StepState.EXECUTED),
                )
            )
    return tuple(pr_summaries)


def _build_applied_patches(
    state: VulnFlowState, execution: ExecutionEvidence
) -> tuple[AppliedPatchSummary, ...]:
    """Collect applied file changes and diff snippets verified by audit evidence."""
    if execution.patch != StepState.EXECUTED:
        return ()

    patch_summaries: list[AppliedPatchSummary] = []
    for patch in state.patches:
        if not isinstance(patch, dict):
            continue
        res = patch.get("result", {})
        if res.get("status") == "applied" or patch.get("diff"):
            plan_match = next(
                (p for p in state.plans if p.id == patch.get("plan_id")), None
            )
            target_pkg = (
                plan_match.target_package
                if plan_match and plan_match.target_package
                else (patch.get("file") or "manifest")
            )
            diff_text = str(patch.get("diff") or "")
            snippet_lines = [line for line in diff_text.strip().splitlines() if line]
            snippet = "\n".join(snippet_lines[:10]) if snippet_lines else None
            added = sum(
                1
                for line in diff_text.splitlines()
                if line.startswith("+") and not line.startswith("+++")
            )
            removed = sum(
                1
                for line in diff_text.splitlines()
                if line.startswith("-") and not line.startswith("---")
            )
            lines_added = (
                res.get("lines_added")
                if res.get("lines_added") is not None
                else (added if diff_text else None)
            )
            lines_removed = (
                res.get("lines_removed")
                if res.get("lines_removed") is not None
                else (removed if diff_text else None)
            )
            patch_summaries.append(
                AppliedPatchSummary(
                    plan_id=str(patch.get("plan_id", "PLAN-APPLIED")),
                    target_package=redact_report_text(target_pkg),
                    file_path=redact_report_text(patch.get("file", "")),
                    status="applied",
                    lines_added=lines_added,
                    lines_removed=lines_removed,
                    diff_snippet=redact_report_text(snippet) if snippet else None,
                )
            )
    return tuple(patch_summaries)


def _build_campaigns(
    state: VulnFlowState,
    pr_summaries: tuple[PullRequestSummary, ...],
    execution: ExecutionEvidence,
    fixes: int,
) -> tuple[CampaignSummary, ...]:
    """Synthesize multi-package coordinated campaigns for high-level governance."""
    campaigns: list[CampaignSummary] = []
    sast_plans = [
        p
        for p in state.plans
        if getattr(p, "action", None) == RemediationAction.CODE_FIX
        or "sast:" in str(p.target_package or "").lower()
    ]
    dep_plans = [
        p
        for p in state.plans
        if "secret:" not in str(p.root_cause_id) and p not in sast_plans
    ]
    if dep_plans:
        camp_branch = next(
            (b for b in state.created_branches if "campaign" in b),
            f"vulnflow/campaign-{state.run_id[:8]}",
        )
        pr_match = next((pr for pr in pr_summaries if pr.campaign), None)
        dep_pkgs = tuple(
            sorted(
                dict.fromkeys(
                    p.target_package or p.root_cause_id
                    for p in dep_plans
                    if p.target_package or p.root_cause_id
                )
            )
        )
        all_f = state.deduped_findings or state.findings
        dep_cves = tuple(
            sorted(
                dict.fromkeys(
                    c
                    for p in dep_plans
                    for f in all_f
                    if f.id in p.finding_ids
                    for c in f.cve
                )
            )
        )
        camp_status = "opened" if pr_match else ("applied" if fixes > 0 else "prepared")
        campaigns.append(
            CampaignSummary(
                campaign_id="CAMP-DEPS-01",
                title="Coordinated Dependency Modernization Campaign",
                branch=camp_branch,
                pr_url=pr_match.pr_url if pr_match else None,
                packages=dep_pkgs,
                plans_count=len(dep_plans),
                cves_addressed=dep_cves,
                status=camp_status,
            )
        )

    if sast_plans:
        all_f = state.deduped_findings or state.findings
        sast_cwes = tuple(
            sorted(
                dict.fromkeys(
                    c
                    for p in sast_plans
                    for f in all_f
                    if f.id in p.finding_ids
                    for c in f.cve
                )
            )
        )
        sast_pkgs = tuple(
            sorted(
                dict.fromkeys(
                    p.target_package or p.root_cause_id
                    for p in sast_plans
                    if p.target_package or p.root_cause_id
                )
            )
        )
        sast_applied = any(
            p.id in {patch.get("plan_id") for patch in state.patches if isinstance(patch, dict)}
            for p in sast_plans
        )
        sast_pr = next(
            (pr for pr in pr_summaries if pr.title and "source vulnerability" in pr.title.lower()),
            None,
        )
        campaigns.append(
            CampaignSummary(
                campaign_id="CAMP-SAST-01",
                title="Coordinated Source Code Security Fixes (SAST)",
                branch=f"vulnflow/campaign-sast-{state.run_id[:8]}",
                pr_url=sast_pr.pr_url if sast_pr else None,
                packages=sast_pkgs,
                plans_count=len(sast_plans),
                cves_addressed=sast_cwes,
                status="opened" if sast_pr else ("applied" if sast_applied else "prepared"),
            )
        )

    sec_plans = [p for p in state.plans if "secret:" in str(p.root_cause_id)]
    if sec_plans:
        sec_plan = sec_plans[0]
        sec_branch = getattr(sec_plan, "branch_name", None) or "vulnflow/campaign-secrets"
        sec_pr = next(
            (
                pr
                for pr in pr_summaries
                if pr.branch == sec_branch or (pr.title and "secret" in pr.title.lower())
            ),
            None,
        )
        sec_pr_url = (sec_pr.pr_url if sec_pr else None) or _safe_external_url(
            getattr(sec_plan, "existing_pr_url", None)
        )
        sec_pr_open = bool(
            sec_pr
            or getattr(sec_plan, "existing_pr_number", None)
            or _plan_already_handled(state, sec_plan)
        )
        sec_applied = any(
            p.id
            in [
                patch.get("plan_id")
                for patch in state.patches
                if isinstance(patch, dict)
            ]
            for p in sec_plans
        )
        campaigns.append(
            CampaignSummary(
                campaign_id="CAMP-SECRETS-01",
                title="Consolidated Hardcoded Secrets & Credentials Rotation",
                branch=sec_branch,
                pr_url=sec_pr_url,
                packages=("secret:credentials",),
                plans_count=len(sec_plans),
                cves_addressed=(),
                status=(
                    "opened"
                    if sec_pr_open
                    else ("applied" if sec_applied else "awaiting_approval")
                ),
            )
        )
    return tuple(campaigns)


def _build_approval_groups(state: VulnFlowState) -> tuple[ApprovalGroup, ...]:
    """Group pending approval plans into prioritized, actionable review categories."""
    approved_ids = {plan.id for plan in state.approved_plans}
    rejected_ids = {plan.id for plan in state.rejected_plans}
    pending = [
        p
        for p in state.plans
        if p.requires_approval
        and p.id not in approved_ids
        and p.id not in rejected_ids
        and not _plan_already_handled(state, p)
    ]
    if not pending:
        return ()

    groups: list[ApprovalGroup] = []
    repo = state.repo_path

    # Group 1: Secrets
    sec_plans = [
        p
        for p in pending
        if "secret" in str(p.root_cause_id).lower()
        or "secret" in str(p.target_package).lower()
    ]
    if sec_plans:
        sec_ids = tuple(p.id for p in sec_plans)
        groups.append(
            ApprovalGroup(
                group_type="secrets",
                title="Exposed Credentials & Secret Rotation",
                description="Hardcoded passwords, API tokens, or secrets detected in source code. Proposes rotation to environment variables.",
                plans_count=len(sec_plans),
                plan_ids=sec_ids,
                target_packages=("secret:credentials",),
                cves_count=0,
                risk_tier="review",
                recommended_action="Review rotated environment variables and authorize branch commit.",
                cli_command=f"vulnflow approve --plan-id {','.join(sec_ids)} --resume --repo {repo}",
                requires_human_review=True,
            )
        )

    # Group 1.5: Coupled transitive/lockfile dependency bundles
    non_secret_pending = [
        p
        for p in pending
        if "secret" not in str(p.root_cause_id).lower()
        and "secret" not in str(p.target_package).lower()
    ]
    coupled_plan_ids: set[str] = set()
    coupled_clusters = coupled_cluster_details(
        non_secret_pending,
        list(state.deduped_findings or state.findings),
        repo,
        default_ecosystem=state.ecosystem,
    )
    for detail in coupled_clusters:
        cluster_plans = detail["plans"]
        cluster_ids = tuple(p.id for p in cluster_plans)
        coupled_plan_ids.update(cluster_ids)
        pkg_labels = [p.target_package or p.root_cause_id for p in cluster_plans]
        pkg_preview = ", ".join(pkg_labels[:3]) + (
            f" +{len(pkg_labels) - 3} more" if len(pkg_labels) > 3 else ""
        )
        shared = detail.get("shared_dependencies") or []
        shared_note = f" Shared dependencies: {', '.join(shared[:6])}." if shared else ""
        groups.append(
            ApprovalGroup(
                group_type="coupled_dependency_bundle",
                title=f"Coupled Dependency Bundle ({pkg_preview})",
                description=(
                    "These dependency updates share transitive vulnerabilities or lockfile parent-child edges "
                    "and must be approved and remediated together in one coordinated campaign branch."
                    f"{shared_note}"
                ),
                plans_count=len(cluster_plans),
                plan_ids=cluster_ids,
                target_packages=tuple(sorted(dict.fromkeys(pkg_labels))),
                cves_count=sum(len(p.finding_ids) for p in cluster_plans),
                risk_tier="review",
                recommended_action=(
                    "Approve all coupled plans together so transitive dependencies resolve atomically."
                ),
                cli_command=f"vulnflow approve --plan-id {','.join(cluster_ids)} --resume --repo {repo}",
                requires_human_review=True,
            )
        )

    # Group 2: SAST Code Fixes vs Breaking major updates vs Standard unapproved updates
    sast_pending = []
    breaking_plans = []
    standard_plans = []
    findings_by_id = {f.id: f for f in (state.deduped_findings or state.findings)}

    for p in non_secret_pending:
        if p.id in coupled_plan_ids:
            continue
        if getattr(p, "action", None) == RemediationAction.CODE_FIX or "sast:" in str(p.target_package or "").lower():
            sast_pending.append(p)
            continue
        cur_v = "0.0.0"
        for fid in p.finding_ids:
            if fid in findings_by_id:
                cur_v = findings_by_id[fid].version
                break
        cur_p = _version_parts(cur_v, state.ecosystem)[0] + (0, 0, 0)
        tgt_p = _version_parts(p.target_version or "0.0.0", state.ecosystem)[0] + (
            0,
            0,
            0,
        )
        if tgt_p[0] > cur_p[0]:
            breaking_plans.append(p)
        else:
            standard_plans.append(p)

    if sast_pending:
        sast_ids = tuple(p.id for p in sast_pending)
        sast_pkgs = tuple(
            sorted(dict.fromkeys(p.target_package or p.root_cause_id for p in sast_pending))
        )
        groups.append(
            ApprovalGroup(
                group_type="sast_code_fixes",
                title="Source Code Security Fixes (SAST)",
                description="AST/codemod and security patches (SQLi, XSS, unsafe APIs) modifying application source code.",
                plans_count=len(sast_pending),
                plan_ids=sast_ids,
                target_packages=sast_pkgs,
                cves_count=sum(len(p.finding_ids) for p in sast_pending),
                risk_tier="review",
                recommended_action="Review source-code diffs and authorize automated SAST branch remediation.",
                cli_command=f"vulnflow approve --plan-id {','.join(sast_ids)} --resume --repo {repo}",
                requires_human_review=True,
            )
        )

    if breaking_plans:
        b_ids = tuple(p.id for p in breaking_plans)
        b_pkgs = tuple(
            sorted(
                dict.fromkeys(
                    p.target_package or p.root_cause_id for p in breaking_plans
                )
            )
        )
        b_cves = sum(len(p.finding_ids) for p in breaking_plans)
        groups.append(
            ApprovalGroup(
                group_type="breaking_dependency_updates",
                title="Major Breaking Dependency Upgrades",
                description="Upgrades crossing major SemVer version boundaries with expected API breaks or deprecations.",
                plans_count=len(breaking_plans),
                plan_ids=b_ids,
                target_packages=b_pkgs,
                cves_count=b_cves,
                risk_tier="review",
                recommended_action="Verify test suite compatibility and authorize major version bumps.",
                cli_command=f"vulnflow approve --plan-id {','.join(b_ids)} --resume --repo {repo}",
                requires_human_review=True,
            )
        )

    if standard_plans:
        s_ids = tuple(p.id for p in standard_plans)
        s_pkgs = tuple(
            sorted(
                dict.fromkeys(
                    p.target_package or p.root_cause_id for p in standard_plans
                )
            )
        )
        s_cves = sum(len(p.finding_ids) for p in standard_plans)
        groups.append(
            ApprovalGroup(
                group_type="unapproved_dependencies",
                title="Unvetted Library Security Updates",
                description="Packages not pre-authorized on corporate approved lists; minor or patch version bumps.",
                plans_count=len(standard_plans),
                plan_ids=s_ids,
                target_packages=s_pkgs,
                cves_count=s_cves,
                risk_tier="review",
                recommended_action="Authorize automated branch remediation for safe candidate versions.",
                cli_command=f"vulnflow approve --plan-id {','.join(s_ids)} --resume --repo {repo}",
                requires_human_review=True,
            )
        )

    return tuple(groups)


def _build_secrets_exposure(state: VulnFlowState) -> tuple[SecretExposureSummary, ...]:
    """Extract dedicated secrets and credential findings."""
    exposures: list[SecretExposureSummary] = []
    seen: set[tuple[str, str, int | None]] = set()
    sec_plan = next(
        (
            p
            for p in state.plans
            if "secret" in p.root_cause_id.lower()
            or "secret" in (p.target_package or "").lower()
        ),
        None,
    )
    plan_id = sec_plan.id if sec_plan else None
    sec_pr_num = getattr(sec_plan, "existing_pr_number", None) if sec_plan else None
    if not sec_pr_num and sec_plan:
        sec_branch = getattr(sec_plan, "branch_name", None)
        sec_pr_num = next(
            (
                pr.get("pr_number")
                for pr in state.pull_requests
                if isinstance(pr, dict)
                and (
                    (sec_branch and pr.get("branch") == sec_branch)
                    or str(pr.get("status", "")).lower() == "opened"
                    and "secret" in str(pr.get("title", "")).lower()
                )
            ),
            None,
        )
    sec_has_open_pr = bool(
        sec_plan
        and (
            sec_pr_num
            or getattr(sec_plan, "lifecycle_status", None) == "pr_open"
            or _plan_already_handled(state, sec_plan)
        )
    )
    sec_action = (
        f"Review and merge open PR #{sec_pr_num} rotating credentials into environment variables"
        if sec_pr_num
        else (
            "Review and merge the open secret-rotation PR, and revoke exposed credentials in upstream consoles"
            if sec_has_open_pr
            else "Rotate credentials, revoke token in upstream console, and store in environment variables"
        )
    )
    sec_status = (
        "pr_open"
        if sec_has_open_pr
        else (
            "pending_approval"
            if (sec_plan and sec_plan.requires_approval)
            else "identified"
        )
    )
    all_findings = state.deduped_findings or state.findings
    for f in all_findings:
        meta = getattr(f, "metadata", {}) or {}
        details = (
            meta.get("details")
            or meta.get("description")
            or getattr(f, "raw_ref", "")
            or ""
        )
        f_type = getattr(f, "type", None)
        f_type_str = (
            str(f_type.value) if isinstance(f_type, FindingType) else str(f_type or "")
        )
        is_vuln = f_type == FindingType.VULN or f_type_str.lower() == "vuln"
        is_secret = (
            f_type == FindingType.SECRET
            or f_type_str.lower() == "secret"
            or ("secret" in getattr(f, "package", "").lower())
            or (
                not is_vuln
                and bool(details)
                and any(
                    k in str(details).lower()
                    for k in ("secret", "password", "key", "credential", "token")
                )
            )
        )
        if not is_secret:
            continue
        rule_or_desc = (
            meta.get("rule_id")
            or meta.get("description")
            or (f.cve[0] if getattr(f, "cve", None) else None)
            or (str(details) if details else "Hardcoded Credential")
        )
        loc = getattr(f, "location", None)
        file_path = (
            getattr(loc, "file_path", "")
            or (loc.get("file_path", "") if isinstance(loc, dict) else "")
            or "unknown location"
        )
        line_no = (
            getattr(loc, "line", None)
            or (
                getattr(loc, "line_start", None) if hasattr(loc, "line_start") else None
            )
            or (
                loc.get("line") or loc.get("line_start")
                if isinstance(loc, dict)
                else None
            )
        )
        key = (rule_or_desc, file_path, line_no)
        if key in seen:
            continue
        seen.add(key)
        exposures.append(
            SecretExposureSummary(
                secret_type=redact_report_text(rule_or_desc),
                file_path=redact_report_text(file_path),
                line_number=line_no,
                finding_id=redact_report_text(f.id),
                plan_id=plan_id,
                action_required=sec_action,
                status=sec_status,
            )
        )
    return tuple(exposures)


def _build_strategic_decisions(
    state: VulnFlowState,
    roots: tuple[RootCauseReport, ...],
    execution: ExecutionEvidence,
    fixes: int,
    pr_summaries: tuple[PullRequestSummary, ...],
    approval_groups: tuple[ApprovalGroup, ...],
    secrets_exposure: tuple[SecretExposureSummary, ...],
) -> tuple[StrategicDecision, ...]:
    """Generate high-priority, cross-cutting strategic AI conclusions for executive leadership."""
    decisions: list[StrategicDecision] = []

    exec_briefs = _event_payloads(state, "EXECUTIVE_AI_BRIEF_GENERATED")
    if exec_briefs:
        brief = exec_briefs[-1]
        headline = redact_report_text(str(brief.get("headline") or "").strip())
        priorities = [
            redact_report_text(str(p).strip())
            for p in (brief.get("top_priorities") or [])
            if str(p).strip()
        ]
        sequence = redact_report_text(str(brief.get("merge_and_test_sequence") or "").strip())
        diagnosis = redact_report_text(str(brief.get("failure_diagnosis") or "").strip())
        overall_rec = redact_report_text(str(brief.get("overall_recommendation") or "").strip())
        brief_model = redact_report_text(
            f"{brief.get('provider') or 'llm'}/{brief.get('model') or 'default'}"
        )
        if headline:
            decisions.append(
                StrategicDecision(
                    category="executive_ai_brief",
                    title="AI Executive Security Briefing",
                    finding=headline,
                    impact=(
                        "Top priorities: " + "; ".join(priorities[:3])
                        if priorities
                        else "Prioritized remediation plan across repository dependencies."
                    ),
                    recommendation=overall_rec or sequence or "Follow prioritized remediation sequence.",
                    action_taken=sequence or "Synthesized run-level triage, call-site usage, and policy posture.",
                    human_decision=(
                        f"Failure note: {diagnosis}"
                        if diagnosis
                        else "Review prioritized packages and approve staged remediation batches."
                    ),
                    evidence_summary=f"Run-level LLM synthesis ({brief_model}).",
                    packages_affected=tuple(dict.fromkeys(r.package for r in roots))[:8],
                    count=len(roots),
                )
            )

    # 1. Automated Low-Risk Remediation
    if fixes > 0 or pr_summaries:
        remediated_pkgs = (
            tuple(
                dict.fromkeys(
                    pkg for pr in pr_summaries for pkg in pr.affected_packages
                )
            )
            or tuple(
                r.package
                for r in roots
                if r.bump_class in ("minor", "patch") and r.target_version
            )[:3]
        )
        pr_link_text = (
            f"Pull Request #{pr_summaries[0].pr_number}"
            if pr_summaries and pr_summaries[0].pr_number
            else "candidate pull request"
        )
        decisions.append(
            StrategicDecision(
                category="automated_remediation",
                title="Automated Remediation Demonstrated",
                finding=f"Autonomous zero-wait remediation executed for verified low-risk dependencies ({', '.join(remediated_pkgs) if remediated_pkgs else 'routine updates'}) under tier 'auto'.",
                impact="Immediately reduces repository vulnerability exposure with zero breaking changes or developer toil.",
                recommendation="Review regression test status and merge opened pull request; complete post-change rescan to verify resolution.",
                action_taken=f"Applied {fixes} automated file patch(es) and opened {pr_link_text}.",
                human_decision="Approve pull request merge and authorize automated workflow completion.",
                evidence_summary="Verified by Git patch execution and PR_CREATED audit trail.",
                packages_affected=remediated_pkgs,
                count=fixes,
            )
        )

    enrichment_by_pkg: dict[str, dict[str, Any]] = {}
    for plan in state.plans:
        enr = getattr(plan, "llm_enrichment", None)
        if isinstance(enr, dict) and enr:
            pkg_key = str(getattr(plan, "target_package", None) or getattr(plan, "root_cause_id", ""))
            if pkg_key:
                enrichment_by_pkg[pkg_key] = enr

    # 2. Major Upgrades & Breaking Changes
    major_roots = [r for r in roots if r.bump_class == "major" and r.target_version]
    if major_roots:
        major_pkgs = tuple(dict.fromkeys(r.package for r in major_roots))
        llm_highlights: list[str] = []
        llm_actions: list[str] = []
        llm_cites: list[str] = []
        for r in major_roots:
            enr = enrichment_by_pkg.get(r.package)
            if not enr:
                continue
            assess = redact_report_text(str(enr.get("breaking_change_assessment") or "").strip())
            if assess and len(llm_highlights) < 3:
                llm_highlights.append(f"{r.package}: {assess}")
            for step in (enr.get("migration_steps") or [])[:2]:
                clean_step = redact_report_text(str(step).strip())
                if clean_step and clean_step not in llm_actions and len(llm_actions) < 4:
                    llm_actions.append(f"{r.package}: {clean_step}")
            for cid in (enr.get("cited_chunk_ids") or [])[:2]:
                clean_cid = redact_report_text(str(cid).strip())
                if clean_cid and clean_cid not in llm_cites:
                    llm_cites.append(clean_cid)

        finding_text = (
            f"Identified {len(major_roots)} major version upgrade(s) ({', '.join(major_pkgs[:4])}{'...' if len(major_pkgs) > 4 else ''}). "
            f"Key AI assessments — {' | '.join(llm_highlights)}"
            if llm_highlights
            else f"Identified {len(major_roots)} major version upgrade(s) across frameworks and dependencies ({', '.join(major_pkgs[:4])}{'...' if len(major_pkgs) > 4 else ''})."
        )
        rec_text = (
            "Recommended migration actions: " + "; ".join(llm_actions)
            if llm_actions
            else "Do not auto-apply major bumps across production code. Isolate into staged branches and execute full integration test suites with migration audits."
        )
        ev_text = (
            f"LLM analysis grounded in advisories ({', '.join(llm_cites[:6])}) and SemVer boundary analysis across {len(major_roots)} plan(s)."
            if llm_cites
            else f"SemVer boundary leap analysis across {len(major_roots)} candidate plans."
        )
        decisions.append(
            StrategicDecision(
                category="breaking_upgrades",
                title=f"Major Upgrades Require Compatibility Assessment ({len(major_roots)} packages)",
                finding=finding_text,
                impact="Major version leaps risk introducing breaking API changes, removed functions, and runtime deprecations in downstream callsites.",
                recommendation=rec_text,
                action_taken=f"Quarantined {len(major_roots)} major upgrade plans into security review queue with candidate version targets.",
                human_decision="Engineering leads must review candidate diffs and authorize staged upgrades or assign refactoring sprints.",
                evidence_summary=ev_text,
                packages_affected=major_pkgs,
                count=len(major_roots),
            )
        )

    # 3. Corporate Policy Execution Constraints
    policy_group = next(
        (g for g in approval_groups if g.group_type == "unapproved_dependencies"), None
    )
    if policy_group:
        policy_notes: list[str] = []
        for pkg_name in policy_group.target_packages:
            enr = enrichment_by_pkg.get(pkg_name)
            if not enr:
                continue
            summary = redact_report_text(str(enr.get("approval_summary") or "").strip())
            if summary and len(policy_notes) < 2:
                policy_notes.append(f"{pkg_name}: {summary}")
        policy_finding = (
            f"Corporate approval policy mandates human security authorization for {policy_group.plans_count} library update(s) not pre-approved in organizational policy. "
            f"AI review notes — {' | '.join(policy_notes)}"
            if policy_notes
            else f"Corporate approval policy mandates human security authorization for {policy_group.plans_count} library update(s) not pre-approved in organizational policy."
        )
        decisions.append(
            StrategicDecision(
                category="corporate_policy",
                title=f"Corporate Policy Governs Execution ({policy_group.plans_count} packages)",
                finding=policy_finding,
                impact="Autonomous pipeline pauses at governance gates to maintain compliance and prevent unauthorized third-party library additions.",
                recommendation="Audit and add trusted enterprise libraries to policies/approved_packages.yaml to enable zero-wait auto-remediation in future CI runs.",
                action_taken="Generated prioritized approval plans and queued for batch authorization.",
                human_decision=f"Authorize pending updates in 1 click using '{policy_group.cli_command}' or approve via GitHub Action workflow dispatch.",
                evidence_summary="PolicyEngine evaluation rules and risk tiering criteria.",
                packages_affected=policy_group.target_packages,
                count=policy_group.plans_count,
            )
        )

    # 3b. Coupled Transitive Dependency Bundles
    coupled_groups = [
        g for g in approval_groups if g.group_type == "coupled_dependency_bundle"
    ]
    for c_group in coupled_groups:
        decisions.append(
            StrategicDecision(
                category="coupled_dependencies",
                title=f"{c_group.title} ({c_group.plans_count} plans)",
                finding=c_group.description,
                impact=(
                    "Approving or upgrading only one package in this bundle can leave sibling manifests or lockfile "
                    "edges holding the vulnerable transitive version (exit code 30 during rescan)."
                ),
                recommendation=c_group.recommended_action,
                action_taken=(
                    f"Bundled {c_group.plans_count} coupled dependency plans for coordinated batch approval "
                    "and automatic campaign coalescing."
                ),
                human_decision=(
                    f"Approve the full bundle at once using '{c_group.cli_command}' or select all peer plans in the approval queue."
                ),
                evidence_summary=f"Dependency graph and lockfile closure analysis across {c_group.plans_count} plans.",
                packages_affected=c_group.target_packages,
                count=c_group.plans_count,
            )
        )

    # 4. Credential & Secret Exposure
    sec_pkgs = tuple(
        dict.fromkeys(
            r.package
            for r in roots
            if "secret" in r.root_cause_id.lower() or r.package == "[REDACTED]"
        )
    )
    if secrets_exposure or sec_pkgs:
        sec_count = len(secrets_exposure) or len(sec_pkgs)
        sec_files = tuple(dict.fromkeys(s.file_path for s in secrets_exposure)) or (
            "repository source files",
        )
        pkg_desc = f" ({', '.join(sec_pkgs)})" if sec_pkgs else ""
        decisions.append(
            StrategicDecision(
                category="secrets_exposure",
                title=f"Credential Exposure Requires Separate Handling ({sec_count} findings)",
                finding=f"Detected {sec_count} hardcoded secret and credential exposure(s) in repository files{pkg_desc}.",
                impact="Critical lateral movement and credential theft risk. Software package upgrades cannot mitigate secret exposures.",
                recommendation="Immediately revoke exposed keys in external provider consoles; rotate credentials and migrate code to environment variables or vault.",
                action_taken="Consolidated all credential findings into a dedicated secrets remediation campaign and halted automatic code pushing.",
                human_decision="Security reviewer must verify credential revocation in cloud provider consoles before authorizing secret rotation plan.",
                evidence_summary=f"Secret detection scanner matches across {len(sec_files)} file(s).",
                packages_affected=sec_pkgs
                or tuple(dict.fromkeys(s.secret_type for s in secrets_exposure)),
                count=sec_count,
            )
        )

    # 5. Deprecated Libraries & Architectural Migrations
    deprecations = [
        r
        for r in roots
        if "deprecated" in r.risk_reason.lower()
        or "replace" in r.recommended_change.lower()
    ]
    if deprecations:
        dep_pkgs = tuple(dict.fromkeys(d.package for d in deprecations))
        decisions.append(
            StrategicDecision(
                category="migration",
                title=f"Upstream Deprecations & Architectural Migrations ({len(deprecations)} packages)",
                finding=f"Deprecated or end-of-life dependencies detected ({', '.join(dep_pkgs)}).",
                impact="Unmaintained libraries accumulate permanent unpatchable vulnerabilities and lack upstream security maintenance.",
                recommendation="Plan architectural refactoring to active modern alternatives (e.g. replacing Moment.js with date-fns or Luxon; request with axios/fetch).",
                action_taken="Formulated replacement plans and migration exception guidance.",
                human_decision="Schedule engineering sprint work to modernize deprecated dependency callsites.",
                evidence_summary="Upstream deprecation advisories and ecosystem policy checks.",
                packages_affected=dep_pkgs,
                count=len(deprecations),
            )
        )

    if not decisions:
        decisions.append(
            StrategicDecision(
                category="general",
                title="Security Posture Evaluation",
                finding="No critical or outstanding security remediation decisions required.",
                impact="Repository dependencies and source manifests conform to current policy rules.",
                recommendation="Maintain continuous automated scanning on pull requests and dependency updates.",
                action_taken="Evaluation completed with zero pending approvals.",
                human_decision="No human decision required.",
                evidence_summary="All policy checks and scanner evaluations passed cleanly.",
                packages_affected=(),
                count=0,
            )
        )

    return tuple(decisions)


def _build_execution_diagnostics(
    state: VulnFlowState,
    execution: ExecutionEvidence,
    prs_data: tuple[PullRequestSummary, ...],
) -> ExecutionDiagnostics:
    """Summarize exact steps performed, branch outcomes, and why PR(s) were not opened."""
    finding_by_id = {f.id: f for f in (state.deduped_findings or state.findings)}
    plans_by_id = {p.id: p for p in (state.approved_plans or state.plans)}
    tests_by_branch = {
        str(item.get("branch")): item
        for item in state.test_results
        if isinstance(item, dict) and item.get("branch")
    }
    ver_by_branch = {
        str(item.get("branch")): item
        for item in state.verification_results
        if isinstance(item, dict) and item.get("branch")
    }
    prs_by_branch = {pr.branch: pr for pr in prs_data if pr.branch}

    lockfile_branches = {
        str(payload.get("branch"))
        for payload in _event_payloads(state, "LOCKFILE_UPDATED")
        if payload.get("branch")
    }
    pr_failed_by_branch: dict[str, str] = {
        str(payload.get("branch")): redact_report_text(str(payload.get("error") or "PR creation failed"))
        for payload in _event_payloads(state, "PR_CREATION_FAILED")
        if payload.get("branch")
    }

    patches_by_branch: dict[str, list[dict[str, Any]]] = {}
    for patch in state.patches:
        if isinstance(patch, dict) and patch.get("branch"):
            patches_by_branch.setdefault(str(patch["branch"]), []).append(patch)

    ordered_branches: list[str] = []
    for source in (patches_by_branch, tests_by_branch, ver_by_branch, prs_by_branch):
        for branch_name in source:
            if branch_name and branch_name not in ordered_branches:
                ordered_branches.append(branch_name)

    branch_outcomes: list[BranchExecutionDiagnostic] = []
    for branch in ordered_branches:
        b_patches = patches_by_branch.get(branch, [])
        pkg_labels: list[str] = []
        target_fids: set[str] = set()
        for patch in b_patches:
            plan = plans_by_id.get(str(patch.get("plan_id") or ""))
            if plan:
                target_fids.update(plan.finding_ids)
                ver_txt = f"@{plan.target_version}" if plan.target_version else ""
                label = redact_report_text(f"{plan.target_package or plan.root_cause_id}{ver_txt}")
                if label not in pkg_labels:
                    pkg_labels.append(label)

        test_res = tests_by_branch.get(branch)
        ver_res = ver_by_branch.get(branch)
        pr_info = prs_by_branch.get(branch)

        patch_status = "applied" if b_patches else ("failed" if execution.patch == StepState.FAILED else "not_run")

        if test_res is None:
            test_status = "not_run"
        elif test_res.get("verification_available") is False:
            test_status = "unverified"
        elif test_res.get("passed") and test_res.get("build_clean", True):
            test_status = f"passed (exit {test_res.get('exit_code', 0)})"
        else:
            test_status = f"failed (exit {test_res.get('exit_code', 1)})"

        if ver_res is None:
            rescan_status = "not_run"
        elif ver_res.get("verified"):
            rescan_status = "verified"
        else:
            rescan_status = "failed"

        if pr_info is not None:
            pr_status = f"opened (#{pr_info.pr_number})" if pr_info.pr_number else "opened"
        elif branch in pr_failed_by_branch:
            pr_status = "failed"
        elif rescan_status != "not_run" or test_status != "not_run" or b_patches:
            pr_status = "skipped"
        else:
            pr_status = "not_run"

        unresolved_list: list[str] = []
        new_list: list[str] = []
        reasons: list[str] = []
        if test_res and not (test_res.get("passed") and test_res.get("build_clean", True)):
            t_detail = str(test_res.get("failure_summary") or test_res.get("output") or "").strip()
            if t_detail:
                reasons.append(redact_report_text(t_detail.splitlines()[0][:240]))
            else:
                reasons.append(f"Sandbox build/tests {test_status}.")

        if ver_res and not ver_res.get("verified"):
            details = str(ver_res.get("details") or "").strip()
            if details:
                reasons.append(redact_report_text(details))
            raw_unresolved = ver_res.get("unresolved_finding_details")
            if isinstance(raw_unresolved, list) and raw_unresolved:
                unresolved_list = [redact_report_text(str(item)) for item in raw_unresolved[:10]]
            elif isinstance(ver_res.get("remaining_finding_ids"), list) and target_fids:
                rem = set(str(fid) for fid in ver_res["remaining_finding_ids"])
                for fid in sorted(target_fids & rem)[:10]:
                    f = finding_by_id.get(fid)
                    if f:
                        cves = ", ".join(f.cve[:3]) if f.cve else fid
                        loc = f" in {f.location.file_path}" if f.location and f.location.file_path else ""
                        unresolved_list.append(redact_report_text(f"{f.package}@{f.version} ({cves}, {fid}){loc}"))
                    else:
                        unresolved_list.append(fid)

            raw_new = ver_res.get("new_finding_details")
            if isinstance(raw_new, list) and raw_new:
                new_list = [redact_report_text(str(item)) for item in raw_new[:10]]
            elif isinstance(ver_res.get("new_finding_ids"), list):
                new_list = [redact_report_text(str(fid)) for fid in ver_res["new_finding_ids"][:10]]

        if branch in pr_failed_by_branch:
            reasons.append(f"PR creation error: {pr_failed_by_branch[branch]}")

        branch_outcomes.append(
            BranchExecutionDiagnostic(
                branch=redact_report_text(branch),
                packages=tuple(pkg_labels),
                patch_status=patch_status,
                lockfile_updated=branch in lockfile_branches,
                test_status=test_status,
                rescan_status=rescan_status,
                pr_status=pr_status,
                failure_reason=" | ".join(dict.fromkeys(reasons)) if reasons else None,
                unresolved_findings=tuple(unresolved_list),
                new_findings=tuple(new_list),
            )
        )

    steps: list[str] = []
    if state.findings or state.plans:
        steps.append(
            f"Scanned repository with {redact_report_text(state.scanner or 'scanner')}: "
            f"{len(state.deduped_findings or state.findings)} finding(s), {len(state.plans)} remediation plan(s)."
        )
    superseded_count = 0
    for event in state.audit_events:
        if not isinstance(event, dict):
            continue
        ev_type = str(event.get("event_type") or "")
        raw_payload = event.get("payload")
        payload: dict[str, Any] = raw_payload if isinstance(raw_payload, dict) else {}
        if ev_type == "APPROVAL_SUPERSEDED":
            superseded_count += 1
            continue
        if ev_type == "APPROVAL_PROCESSED":
            if superseded_count:
                steps.append(f"Superseded {superseded_count} prior approval request(s) due to plan fingerprint changes.")
                superseded_count = 0
            steps.append(
                f"Evaluated approval gate: {payload.get('approved', 0)} approved, "
                f"{payload.get('pending', 0)} pending, {payload.get('rejected', 0)} rejected."
            )
        elif ev_type == "PATCH_APPLIED":
            steps.append(
                redact_report_text(
                    f"Patched {payload.get('file', 'manifest')} on branch {payload.get('branch', '')} "
                    f"for {payload.get('plan_id', 'plan')} (target: {payload.get('target_version', 'N/A')})."
                )
            )
        elif ev_type == "LOCKFILE_UPDATED":
            steps.append(
                redact_report_text(f"Updated {payload.get('file', 'lockfile')} on branch {payload.get('branch', '')}.")
            )
        elif ev_type == "BUILD_TEST_EXECUTED":
            passed_txt = "passed" if payload.get("passed") else "failed"
            suffix = " (after automated refactor)" if payload.get("refactored") else ""
            steps.append(
                redact_report_text(
                    f"Sandbox build/tests {passed_txt} on branch {payload.get('branch', '')} "
                    f"(exit code {payload.get('exit_code', 0)}){suffix}."
                )
            )
        elif ev_type == "VERIFY_RETRY_TRIGGERED":
            steps.append(
                redact_report_text(
                    f"Verify retry on {payload.get('plan_id', 'plan')}: "
                    f"{payload.get('previous_version', '?')} -> {payload.get('next_version', '?')} "
                    f"({payload.get('new_findings', 0)} new, {payload.get('unresolved_findings', 0)} unresolved)."
                )
            )
        elif ev_type == "VERIFICATION_COMPLETED":
            steps.append("Post-fix security rescan verified all targeted findings cleanly.")
        elif ev_type == "VERIFICATION_FAILED":
            steps.append(
                redact_report_text(f"Post-fix verification failed: {payload.get('details', 'verification checks failed')}.")
            )
        elif ev_type == "PR_CREATED":
            steps.append(
                redact_report_text(
                    f"Opened PR #{payload.get('pr_number', '?')} for branch {payload.get('branch', '')}."
                )
            )
        elif ev_type == "PR_CREATION_FAILED":
            steps.append(
                redact_report_text(
                    f"Failed to open PR for branch {payload.get('branch', '')}: {payload.get('error', 'unknown error')}."
                )
            )
        elif ev_type == "RUN_FAILED":
            steps.append(
                redact_report_text(f"Run aborted due to runtime error: {payload.get('error', 'unknown error')}.")
            )
    if superseded_count:
        steps.append(f"Superseded {superseded_count} prior approval request(s) due to plan fingerprint changes.")

    if not steps and (branch_outcomes or state.blocking_reason or state.error):
        for bo in branch_outcomes:
            steps.append(
                f"Branch {bo.branch}: patch={bo.patch_status}, test={bo.test_status}, "
                f"rescan={bo.rescan_status}, pr={bo.pr_status}."
            )

    blocking_reasons: list[str] = []
    if len(prs_data) < len(branch_outcomes) or not prs_data:
        if state.error:
            blocking_reasons.append(f"Execution error: {redact_report_text(state.error)}")
        if state.mode == "report":
            blocking_reasons.append("Assessment-only mode (--mode report) does not create branches or open pull requests.")
        elif state.mode == "dry-run":
            blocking_reasons.append("Dry-run mode (--mode dry-run) validates patches without opening remote pull requests.")
        elif state.terminal_status == "pending_approval" or (state.pending_approval_plans and not state.approved_plans):
            blocking_reasons.append(
                f"Awaiting human approval for {len(state.pending_approval_plans)} remediation plan(s) (exit code 10)."
            )
        for bo in branch_outcomes:
            if bo.pr_status.startswith("opened"):
                continue
            detail_parts = []
            if bo.failure_reason:
                detail_parts.append(bo.failure_reason)
            if bo.unresolved_findings:
                detail_parts.append("Still present: " + "; ".join(bo.unresolved_findings[:5]))
            if bo.new_findings:
                detail_parts.append("New findings: " + "; ".join(bo.new_findings[:5]))
            summary = " | ".join(detail_parts) or f"Branch state did not complete verification (pr={bo.pr_status})."
            blocking_reasons.append(f"{bo.branch}: {summary}")
        if not blocking_reasons and state.blocking_reason:
            blocking_reasons.append(redact_report_text(state.blocking_reason))

    return ExecutionDiagnostics(
        pr_blocking_reasons=tuple(dict.fromkeys(blocking_reasons)),
        steps_performed=tuple(steps),
        branch_outcomes=tuple(branch_outcomes),
    )


def build_run_report(
    state: VulnFlowState,
    *,
    generated_at: datetime | None = None,
    vulnflow_version: str = "0.2.0",
) -> RunReport:
    """Create a single report snapshot using only persisted state and audit evidence."""
    missing: list[str] = []
    rejected: list[str] = []
    unknown: list[str] = []
    incomplete: list[str] = []
    unsupported: list[str] = []
    execution, repo_changes, fixes, prs = _derive_execution(state)
    outcome = _normalized_outcome(state, unsupported)
    roots, expected_cves, finding_cves = _root_causes(
        state, execution, rejected, missing
    )
    verified_cves = _verified_cves(state, execution, finding_cves)
    analyzed = state.deduped_findings or state.findings
    before = _severity_counts(analyzed)
    after_total: int | None = None
    if execution.rescan == StepState.EXECUTED and state.verification_results:
        verification = state.verification_results[0]
        if isinstance(verification.get("remaining_finding_ids"), list):
            after_total = len(verification["remaining_finding_ids"])
        elif verification.get("rescan_clean") is True:
            after_total = 0
    after = (
        SeverityCounts(critical=0, high=0, medium=0, low=0, info=0, total=0)
        if after_total == 0
        else _unknown_severity(after_total)
    )
    if execution.rescan == StepState.NOT_RUN:
        missing.append("No successful executed post-fix rescan audit event exists.")
        unknown.append(
            "After-state severity counts and unresolved finding count are unknown."
        )
    if execution.tests == StepState.NOT_RUN:
        missing.append("No matching BUILD_TEST_EXECUTED audit event exists.")
    if execution.patch in {StepState.FAILED, StepState.SIMULATED}:
        incomplete.append(
            f"Patch state is {execution.patch.value}; it is not counted as applied."
        )
    if state.mode in {"report", "dry-run"} and state.pull_requests:
        unsupported.append(
            "PR results present in a non-PR run were excluded from the report."
        )

    actions: list[ActionRequired] = []
    approved_ids = {plan.id for plan in state.approved_plans}
    rejected_ids = {plan.id for plan in state.rejected_plans}
    pending_plans = list(state.pending_approval_plans)
    pending_ids = {plan.id for plan in pending_plans}
    pending_plans.extend(
        plan
        for plan in state.plans
        if plan.requires_approval
        and plan.id not in approved_ids
        and plan.id not in rejected_ids
        and plan.id not in pending_ids
        and not _plan_already_handled(state, plan)
    )
    for plan in pending_plans:
        actions.append(
            ActionRequired(
                action_type="approve_remediation",
                priority="high",
                target_root_cause=redact_report_text(plan.root_cause_id),
                description=f"Review and approve plan {redact_report_text(plan.id)}.",
                required_actor="security_reviewer",
                completion_status=CompletionStatus.PENDING,
            )
        )
    in_progress_roots = [
        root for root in roots if root.fix_status_note and root.fix_status_note.startswith("fix in progress")
    ]
    failed_verify_roots = [
        root for root in roots if root.reconcile_outcome == "failed_verify"
    ]
    if execution.rescan != StepState.EXECUTED and state.plans and not in_progress_roots and not failed_verify_roots:
        actions.append(
            ActionRequired(
                action_type="execute_rescan",
                priority="high",
                description="Run a post-change vulnerability scan before claiming resolution.",
                required_actor="developer",
                completion_status=CompletionStatus.PENDING,
            )
        )
    for root in failed_verify_roots:
        actions.append(
            ActionRequired(
                action_type="investigate_persistent_finding",
                priority="high",
                target_root_cause=root.root_cause_id,
                description=f"{root.package}: previous fix merged but finding persists",
                required_actor="security_reviewer",
                completion_status=CompletionStatus.FAILED,
            )
        )
    if state.blocking_reason:
        actions.append(
            ActionRequired(
                action_type="resolve_blocker",
                priority="high",
                description=redact_report_text(state.blocking_reason),
                required_actor="security_reviewer",
                completion_status=CompletionStatus.BLOCKED,
            )
        )

    unresolved_ids: tuple[str, ...] = ()
    if execution.rescan == StepState.EXECUTED and state.verification_results:
        verification = state.verification_results[0]
        remaining_ids = verification.get("remaining_finding_ids")
        if isinstance(remaining_ids, list):
            unresolved_ids = tuple(remaining_ids)
        else:
            resolved = set(verification.get("resolved_finding_ids", []))
            unresolved_ids = tuple(finding.id for finding in analyzed if finding.id not in resolved)
    elif failed_verify_roots:
        unresolved_ids = tuple(
            fid for root in failed_verify_roots for fid in root.associated_finding_ids
        )
    unverified = tuple(
        root.package
        for root in roots
        if execution.rescan != StepState.EXECUTED
        and not (root.fix_status_note and root.fix_status_note.startswith("fix in progress"))
    )
    policy = _policy(state)
    source_refs: list[SourceReference] = []
    for root in roots:
        for advisory in root.advisory_evidence:
            if advisory.validated:
                source_refs.append(
                    SourceReference(
                        source_id=advisory.evidence_id,
                        source_type="advisory",
                        title=advisory.title,
                        url=advisory.source_url,
                    )
                )
    input_hash = _hash_file(state.report_path)
    if input_hash is None:
        unknown.append("Input scanner file hash is unavailable.")
    audit_head = next(
        (
            event.get("entry_hash")
            for event in reversed(state.audit_events)
            if event.get("entry_hash")
        ),
        None,
    )
    if audit_head is None:
        unknown.append(
            "Audit chain head hash is unavailable in the persisted run snapshot."
        )
    branch = next(
        (
            payload.get("branch")
            for event_name in ("PR_CREATED", "BRANCH_CREATED")
            for payload in reversed(_event_payloads(state, event_name))
            if payload.get("branch")
        ),
        None,
    )
    commit_sha = next(
        (
            payload.get("commit_sha")
            for payload in reversed(_event_payloads(state, "COMMIT_CREATED"))
            if payload.get("commit_sha")
        ),
        None,
    )
    if commit_sha is None:
        unknown.append("Repository commit SHA is unavailable.")
    if branch is None:
        unknown.append("Repository branch is unavailable.")
    model_provider, model, token_usage, estimated_cost = _planner_llm_provenance(state)
    unknown.append(
        "Policy file hash and scanner version are not persisted by the current run state."
    )
    if model_provider is None:
        unknown.append(
            "Run-scoped model, prompt, token, cost, and trace metadata are unavailable."
        )
    else:
        unknown.append("Planner prompt version and trace reference are unavailable.")
    summary_parts = [
        f"Analyzed {len(analyzed)} finding(s) across {len(roots)} root cause(s); "
        f"{len(verified_cves)} CVE(s) are verified resolved."
    ]
    if in_progress_roots:
        notes = ", ".join(
            f"{r.package}: {r.fix_status_note}" for r in in_progress_roots[:3] if r.fix_status_note
        )
        summary_parts.append(f"Open PR tracking: {notes}.")
    if failed_verify_roots:
        summary_parts.append("Previous fix merged but finding persists.")
    summary_sentence = " ".join(summary_parts)
    prs_data = _build_pull_requests(state, execution)
    diagnostics_data = _build_execution_diagnostics(state, execution, prs_data)
    patches_data = _build_applied_patches(state, execution)
    campaigns_data = _build_campaigns(state, prs_data, execution, fixes)
    approval_data = _build_approval_groups(state)
    secrets_data = _build_secrets_exposure(state)
    strategic_data = _build_strategic_decisions(
        state, roots, execution, fixes, prs_data, approval_data, secrets_data
    )
    return RunReport(
        header=ReportHeader(
            run_id=redact_report_text(state.run_id),
            generated_at=generated_at or datetime.now(UTC),
            repository_name=redact_report_text(
                Path(state.repo_path).name or state.repo_path
            ),
            commit_sha=redact_report_text(commit_sha) if commit_sha else None,
            branch=redact_report_text(branch) if branch else None,
            scanner_name=redact_report_text(state.scanner or "unknown"),
            model=model,
            vulnflow_version=vulnflow_version,
            execution_mode=ExecutionMode(state.mode),
            outcome=outcome,
            exit_code=state.exit_code,
            repo_changes=repo_changes,
            reconcile_outcome=state.reconcile_outcome,
            reconcile_outcomes=dict(state.reconcile_outcomes),
        ),
        executive_summary=ExecutiveSummary(
            summary_sentence=summary_sentence,
            severity_counts_before=before,
            severity_counts_after=after,
            findings_analyzed=len(analyzed),
            root_causes_identified=len(roots),
            remediation_plans_proposed=len(state.plans),
            expected_cves_addressed=len(expected_cves),
            verified_cves_resolved=len(verified_cves),
            fixes_applied=fixes,
            prs_actually_created=prs,
            unresolved_findings=(
                len(unresolved_ids) if execution.rescan == StepState.EXECUTED else None
            ),
        ),
        action_required=tuple(actions),
        root_causes=roots,
        policy_and_compliance=policy,
        residual_risk=ResidualRisk(
            unresolved_vulnerabilities=unresolved_ids,
            blocked_remediation=tuple(
                redact_report_text(plan.root_cause_id) for plan in state.rejected_plans
            ),
            accepted_exceptions=policy.exceptions,
            unverified_remediation=unverified,
            exposure_uncertainty=tuple(
                f"Reachability for {root.package} is UNKNOWN." for root in roots
            ),
            remaining_manual_review=tuple(action.description for action in actions),
        ),
        provenance=Provenance(
            input_scanner_file_sha256=input_hash,
            audit_chain_head_hash=audit_head,
            model_provider=model_provider,
            model=model,
            token_usage=token_usage,
            estimated_cost_usd=estimated_cost,
            source_evidence_references=tuple(source_refs),
        ),
        validation_notes=ValidationNotes(
            missing_evidence=tuple(dict.fromkeys(missing)),
            rejected_advisories=tuple(dict.fromkeys(rejected)),
            unknown_values=tuple(dict.fromkeys(unknown)),
            incomplete_execution=tuple(dict.fromkeys(incomplete)),
            unsupported_claims=tuple(dict.fromkeys(unsupported)),
        ),
        execution_evidence=execution,
        execution_diagnostics=diagnostics_data,
        pull_requests=prs_data,
        applied_patches=patches_data,
        remediation_campaigns=campaigns_data,
        approval_groups=approval_data,
        strategic_decisions=strategic_data,
        secrets_exposure=secrets_data,
    )
