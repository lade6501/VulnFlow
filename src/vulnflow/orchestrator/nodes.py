"""
src/vulnflow/orchestrator/nodes.py
Implements individual state transformation node handlers in LangGraph.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from vulnflow.adapters.ecosystem.maven import MavenAdapter
from vulnflow.adapters.ecosystem.npm import NPMAdapter
from vulnflow.adapters.ecosystem.pip import PipAdapter
from vulnflow.adapters.input.gitleaks import GitleaksAdapter
from vulnflow.adapters.input.grype import GrypeAdapter
from vulnflow.adapters.input.osv import OSVAdapter
from vulnflow.adapters.input.sarif import SARIFAdapter
from vulnflow.adapters.input.trivy import TrivyAdapter
from vulnflow.agents.fixer import default_fixer_agent
from vulnflow.agents.planner import default_planner_agent, scan_repo_package_usage
from vulnflow.agents.rootcause import default_rootcause_agent
from vulnflow.agents.secrets import default_secrets_agent
from vulnflow.agents.triage import default_triage_agent
from vulnflow.agents.verifier import default_verifier_agent
from vulnflow.config import settings
from vulnflow.contracts.finding import Finding, FindingType
from vulnflow.contracts.policy import PolicyStatus
from vulnflow.contracts.remediation_plan import (
    PlanLifecycleStatus,
    ReconcileOutcome,
    RemediationAction,
    RemediationPlan,
    RiskTier,
    VerificationResult,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.core.coupling import (
    bare_pkg_name as _bare_pkg_name,
    coupled_cluster_details,
    find_coupled_plan_clusters as _find_coupled_plan_clusters,
    lockfile_dependency_closure as _lockfile_dependency_closure,
    lockfile_pinned_closures as _lockfile_pinned_closures,
)
from vulnflow.core.dedupe import DeduplicationEngine
from vulnflow.core.redaction import redact_secrets
from vulnflow.core.risk import calculate_sast_risk_tier
from vulnflow.core.sast_catalog import describe_sast_rule
from vulnflow.knowledge.graph.queries import find_blast_radius
from vulnflow.mcp_servers.build_server import build_server
from vulnflow.mcp_servers.git_server import git_server
from vulnflow.mcp_servers.knowledge_server import advisory_search, knowledge_server
from vulnflow.mcp_servers.notify_server import notify_server
from vulnflow.mcp_servers.registry_server import registry_check
from vulnflow.mcp_servers.scan_server import scan_server
from vulnflow.mcp_servers.ticket_server import ticket_server
from vulnflow.observability.tracing import trace_span
from vulnflow.orchestrator.approval import (
    global_approval_gate,
    save_run_state,
    transition_plan_lifecycle,
)
from vulnflow.orchestrator.identity import (
    assign_plan_identity,
    build_pr_marker,
    derive_branch_name,
    infer_plan_ecosystem,
    parse_pr_markers,
    resolve_repo_id,
)
from vulnflow.orchestrator.reconcile import NON_ACTIONABLE_OUTCOMES, is_patchable_plan
from vulnflow.policy.engine import default_policy_engine
from vulnflow.reporting.pr_comment import format_campaign_pr_body, format_pr_body
from vulnflow.store.run_store import default_run_store
from vulnflow.store.supabase_store import SupabaseStoreError

logger = logging.getLogger("vulnflow.orchestrator.nodes")


def _require_tool_status(
    result: dict[str, Any], expected: str, operation: str
) -> dict[str, Any]:
    """Fail the workflow when a side-effect tool did not confirm its action."""
    if result.get("status") != expected:
        raise RuntimeError(
            f"{operation} was not confirmed: {result.get('error') or result}"
        )
    return result


def _campaign_id(plan: RemediationPlan) -> str:
    """Group equivalent remediation intents under a stable campaign identity."""
    action = plan.action.value if hasattr(plan.action, "value") else str(plan.action)
    raw = f"{plan.target_package}|{action}|{plan.target_version}".lower()
    return f"CAMPAIGN-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


def _merge_blast_radius(
    local: dict[str, Any], organization: dict[str, Any]
) -> dict[str, Any]:
    """Merge repository and organization graph results without duplicating nodes."""
    tier_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    tiers = [
        str(local.get("blast_radius_tier", "LOW")),
        str(organization.get("blast_radius_tier", "LOW")),
    ]
    tier = max(tiers, key=lambda value: tier_order.get(value, 0))
    dependents = sorted(
        set(local.get("dependents", [])) | set(organization.get("dependents", []))
    )
    services = sorted(
        set(local.get("affected_services", []))
        | set(organization.get("affected_services", []))
    )
    repos = sorted(
        set(local.get("affected_repos", []))
        | set(organization.get("affected_repos", []))
    )
    return {
        "blast_radius_tier": tier,
        "total_affected_dependents": len(dependents),
        "dependents": dependents,
        "affected_services": services,
        "affected_repos": repos,
    }


def _organization_graph_enabled() -> bool:
    """Require an explicit opt-in because the built-in active graph is demo data."""
    return os.getenv("VULNFLOW_ORGANIZATION_GRAPH_ENABLED", "false").lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _load_recent_runs_for_planning(limit: int = 25) -> list[dict[str, Any]]:
    """Fetch bounded historical runs once for optional planning RAG context."""
    import inspect

    try:
        fn = default_run_store.list_runs
        sig = inspect.signature(fn)
        if "include_evidence" in sig.parameters:
            return fn(limit=limit, include_evidence=True)
        return fn(limit=limit)
    except SupabaseStoreError as exc:
        logger.warning("Skipping historical plan outcomes lookup: %s", exc)
        return []


def _previous_plan_outcomes(
    plan: RemediationPlan,
    limit: int = 3,
    *,
    runs: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Retrieve bounded run history for the same remediation target."""
    outcomes: list[dict[str, Any]] = []
    action = plan.action.value if hasattr(plan.action, "value") else str(plan.action)
    candidate_runs = runs if runs is not None else _load_recent_runs_for_planning(limit=25)
    for run in candidate_runs:
        snapshot = run.get("evidence_snapshot", {})
        if not isinstance(snapshot, dict):
            continue
        for old_plan in snapshot.get("plans", []):
            if not isinstance(old_plan, dict):
                continue
            if old_plan.get("target_package") != plan.target_package:
                continue
            if str(old_plan.get("action")) != action:
                continue
            outcomes.append(
                {
                    "run_id": run.get("run_id"),
                    "target_version": old_plan.get("target_version"),
                    "terminal_status": run.get("terminal_status"),
                    "tests_passed": all(
                        result.get("success", result.get("passed", False))
                        for result in snapshot.get("test_results", [])
                        if isinstance(result, dict)
                    )
                    if snapshot.get("test_results")
                    else None,
                    "prs_opened": len(snapshot.get("pull_requests", [])),
                }
            )
            if len(outcomes) >= limit:
                return outcomes
    return outcomes


def _apply_graph_governance(
    plan: RemediationPlan, graph_context: dict[str, Any]
) -> bool:
    """Escalate high-blast-radius automatic work to human review."""
    if (
        graph_context.get("blast_radius_tier") != "HIGH"
        or plan.risk_tier != RiskTier.AUTO
    ):
        return False
    plan.risk_tier = RiskTier.REVIEW
    plan.requires_approval = True
    plan.rationale = (
        f"{plan.rationale.rstrip()}\n"
        "• Graph Governance: Escalated to review because the dependency has a HIGH organizational blast radius."
    )
    return True


def ingest_node(state: VulnFlowState) -> VulnFlowState:
    """Read and normalize scanner findings from report file or scanner tool."""
    state.current_node = "ingest"
    with trace_span("orchestrator.node.ingest", {"run_id": state.run_id}):
        findings: list[Finding] = []

        if state.report_path:
            if not Path(state.report_path).is_file():
                raise ValueError("The submitted scanner report does not exist")
            s_name = (state.scanner or "").lower()
            rep_lower = str(state.report_path).lower()

            # Automatic content inspection if scanner was omitted or default
            if not s_name or s_name == "trivy":
                if "gitleaks" in rep_lower or "secret" in rep_lower:
                    s_name = "gitleaks"
                elif rep_lower.endswith(".sarif") or "sarif" in rep_lower:
                    s_name = "sarif"
                else:
                    try:
                        with open(state.report_path, "r", encoding="utf-8") as _f:
                            _snip = _f.read(3000)
                        if (
                            '"Secret"' in _snip
                            or '"RuleID"' in _snip
                            or '"Fingerprint"' in _snip
                        ):
                            s_name = "gitleaks"
                        elif '"runs"' in _snip and '"tool"' in _snip:
                            s_name = "sarif"
                        elif '"matches"' in _snip and '"artifact"' in _snip:
                            s_name = "grype"
                    except (OSError, UnicodeDecodeError):
                        logger.debug(
                            "Failed reading initial report snippet for format detection"
                        )
            adapter: Any
            if (
                "sarif" in s_name
                or s_name in {"semgrep", "codeql", "bandit", "spotbugs", "sast"}
                or state.report_path.endswith(".sarif")
            ):
                adapter = SARIFAdapter(default_ecosystem=state.ecosystem)
            elif "grype" in s_name:
                adapter = GrypeAdapter(default_ecosystem=state.ecosystem)
            elif "osv" in s_name:
                adapter = OSVAdapter(default_ecosystem=state.ecosystem)
            elif "gitleaks" in s_name or "secret" in s_name:
                adapter = GitleaksAdapter()
            else:
                adapter = TrivyAdapter(default_ecosystem=state.ecosystem)

            findings = adapter.parse_file(state.report_path, repo=state.repo_path)
        else:
            scan = scan_server.scan_verify(
                repo=state.repo_path, scanner=state.scanner
            )
            if not scan.get("complete"):
                raise RuntimeError(f"Initial scan unavailable: {scan.get('error') or 'missing scan evidence'}")
            raw_scan_results = scan.get("findings", [])
            state.raw_findings = raw_scan_results
            for item in raw_scan_results:
                findings.append(Finding.from_dict(item))

        state.findings = findings
        state.append_audit(
            "INGESTION_COMPLETED", "orchestrator", {"findings_count": len(findings)}
        )
        return state


def dedupe_node(state: VulnFlowState) -> VulnFlowState:
    """Deduplicate findings from multiple scanner feeds or recurring runs."""
    state.current_node = "dedupe"
    with trace_span("orchestrator.node.dedupe", {"run_id": state.run_id}):
        engine = DeduplicationEngine()
        state.deduped_findings = engine.deduplicate(state.findings)
        state.append_audit(
            "DEDUPLICATION_COMPLETED",
            "orchestrator",
            {
                "raw": engine.raw_count,
                "deduped": engine.deduped_count,
                "ratio": engine.dedupe_ratio,
            },
        )
        return state


def rootcause_node(state: VulnFlowState) -> VulnFlowState:
    """Group findings by root cause parent dependency in the dependency graph."""
    state.current_node = "rootcause"
    with trace_span("orchestrator.node.rootcause", {"run_id": state.run_id}):
        groups = default_rootcause_agent.group_findings(
            state.deduped_findings,
            repo_path=state.repo_path,
            ecosystem=state.ecosystem,
        )
        state.root_cause_groups = groups
        state.append_audit(
            "ROOTCAUSE_ANALYSIS_COMPLETED",
            "orchestrator",
            {"groups_count": len(state.root_cause_groups)},
        )
        return state


def policy_node(state: VulnFlowState) -> VulnFlowState:
    """Evaluate organizational policy for packages and candidate versions using real PolicyEngine."""
    state.current_node = "policy"
    with trace_span("orchestrator.node.policy", {"run_id": state.run_id}):
        has_blocked_package = False
        for group in state.root_cause_groups:
            rc_id = group["root_cause_id"].replace("PKG-", "")
            rc_pkg = str(group.get("root_cause_package") or "")
            if rc_id.lower().startswith(("sast-", "sast:")) or rc_pkg.lower().startswith("sast:"):
                group["policy"] = {
                    "status": PolicyStatus.APPROVED.value,
                    "rule_matched": "sast_code_remediation_allowed",
                    "replacement": None,
                    "reason": "Source code SAST remediation does not introduce third-party packages",
                }
                continue
            pkg_eco = state.ecosystem
            if ":" in rc_id:
                prefix = rc_id.split(":", 1)[0].lower()
                if prefix in ("pip", "pypi", "python"):
                    pkg_eco = "PyPI"
                elif prefix in ("npm", "node"):
                    pkg_eco = "npm"
            pol = default_policy_engine.check(rc_id, "latest", pkg_eco)
            group["policy"] = pol.to_dict()
            if pol.status in (
                PolicyStatus.BANNED.value,
                PolicyStatus.LICENSE_DENIED.value,
            ):
                has_blocked_package = True

        state.append_audit(
            "POLICY_EVALUATION_COMPLETED",
            "orchestrator",
            {"blocked": has_blocked_package},
        )
        return state


def plan_node(state: VulnFlowState) -> VulnFlowState:
    """Formulate remediation plan using Fix Planner agent backed by real policy and LLM."""
    state.current_node = "plan"
    default_planner_agent.reset_circuit_breaker()
    with trace_span("orchestrator.node.plan", {"run_id": state.run_id}):
        plans: list[RemediationPlan] = []
        plan_contexts: dict[str, dict[str, Any]] = {}
        already_audited: set[str] = set()

        # 1. Group all secret/PII findings into a single consolidated remediation plan (F23)
        all_secret_findings = [
            f for f in state.deduped_findings if f.type == FindingType.SECRET
        ]
        if all_secret_findings:
            sec_plan = default_secrets_agent.plan_consolidated_secret_remediation(
                all_secret_findings, repo_path=state.repo_path
            )
            plans.append(sec_plan)
            already_audited.add(sec_plan.id)
            state.append_audit(
                "PLAN_FORMULATED",
                "secrets_agent",
                {
                    "plan_id": sec_plan.id,
                    "root_cause_id": sec_plan.root_cause_id,
                    "target_package": sec_plan.target_package,
                    "target_version": sec_plan.target_version,
                    "action": "rotate",
                    "risk_tier": "review",
                    "requires_approval": True,
                    "findings_count": len(all_secret_findings),
                },
            )

        # 2. Formulate dependency package upgrade plans
        recent_runs: list[dict[str, Any]] | None = None
        for group in state.root_cause_groups:
            rc_id = group["root_cause_id"]
            if "secret:" in rc_id.lower():
                continue

            f_dicts = group["findings"]
            findings_objs = [Finding.from_dict(f) for f in f_dicts]
            # Skip if finding is a secret (already consolidated above)
            if any(f_obj.type == FindingType.SECRET for f_obj in findings_objs):
                continue

            if any(f_obj.type == FindingType.SAST for f_obj in findings_objs):
                from vulnflow.contracts.remediation_plan import PolicyResult

                primary_f = findings_objs[0]
                meta = primary_f.metadata if isinstance(primary_f.metadata, dict) else {}
                rule_id = str(meta.get("rule_id") or primary_f.package.replace("sast:", "") or rc_id)
                cwes = sorted(
                    {
                        str(c)
                        for f_obj in findings_objs
                        for c in ((f_obj.metadata or {}).get("cwe") or [])
                        if c
                    }
                )
                sast_tier = calculate_sast_risk_tier(
                    primary_f.severity.value if hasattr(primary_f.severity, "value") else str(primary_f.severity),
                    cwe_list=cwes,
                )
                sast_evidence = [
                    {
                        "finding_id": f_obj.id,
                        "rule_id": (f_obj.metadata or {}).get("rule_id") or rule_id,
                        "cwe": (f_obj.metadata or {}).get("cwe") or [],
                        "file_path": f_obj.location.file_path if f_obj.location else "",
                        "line": f_obj.location.line if f_obj.location else None,
                        "message": (f_obj.metadata or {}).get("message") or "",
                        "code_flows": (f_obj.metadata or {}).get("code_flows") or [],
                        "sarif_fixes": (f_obj.metadata or {}).get("sarif_fixes") or [],
                        "snippet": (f_obj.metadata or {}).get("snippet") or "",
                    }
                    for f_obj in findings_objs
                ]
                primary_file = primary_f.location.file_path if primary_f.location else "source"
                primary_line = primary_f.location.line if primary_f.location else None
                loc_str = f"{primary_file}:{primary_line}" if primary_line else primary_file
                cwe_label = ", ".join(cwes) if cwes else "code security"
                rule_desc = describe_sast_rule(rule_id, str(meta.get("message") or ""))
                finding_msg = str(meta.get("message") or rule_desc["description"]).strip()
                sast_plan = RemediationPlan(
                    finding_ids=[f_obj.id for f_obj in findings_objs],
                    root_cause_id=rc_id,
                    action=RemediationAction.CODE_FIX,
                    target_package=f"sast:{rule_id}",
                    target_version=None,
                    policy_result=PolicyResult(
                        status=PolicyStatus.APPROVED.value,
                        rule_matched="sast_code_remediation_allowed",
                        reason=(
                            f"{rule_desc['title']} in {loc_str} ({cwe_label}); "
                            "requires REVIEW-tier diff approval."
                        ),
                    ),
                    risk_tier=sast_tier,
                    requires_approval=(sast_tier != RiskTier.AUTO),
                    evidence=sast_evidence,
                    rationale=(
                        f"{rule_desc['title']} ({rule_id}, {cwe_label}) at `{loc_str}` — "
                        f"{finding_msg}"
                    ),
                )
                is_test_file = any(
                    part in {"test", "tests", "__tests__"} or primary_file.lower().startswith("test_")
                    for part in Path(primary_file).parts
                )
                sev_score = {
                    "critical": 9.5,
                    "high": 7.8,
                    "medium": 5.5,
                    "low": 3.0,
                    "info": 1.0,
                }.get(
                    (primary_f.severity.value if hasattr(primary_f.severity, "value") else str(primary_f.severity)).lower(),
                    5.5,
                )
                plan_contexts[sast_plan.id] = {
                    "run_id": state.run_id,
                    "current_version": "source",
                    "is_direct": True,
                    "dependency_path": [f"sast:{primary_file}"],
                    "graph": {
                        "blast_radius_tier": "MEDIUM" if not is_test_file else "LOW",
                        "total_affected_dependents": 0,
                        "dependents": [],
                        "affected_services": [],
                        "affected_repos": [],
                    },
                    "owners": {
                        "repository_owner": os.getenv("VULNFLOW_REPOSITORY_OWNER", "unknown"),
                        "product_owner": os.getenv("VULNFLOW_PRODUCT_OWNER", "unknown"),
                        "required_approver_groups": [
                            g.strip()
                            for g in os.getenv("VULNFLOW_APPROVER_GROUPS", "security,developer").split(",")
                            if g.strip()
                        ],
                    },
                    "campaign_id": None,
                    "advisories": [
                        {
                            "id": rule_id,
                            "cve": cwes[0] if cwes else rule_id,
                            "title": f"{rule_id} ({cwe_label})",
                            "description": str(meta.get("message") or f"SAST finding in {primary_file}"),
                            "cvss_score": sev_score,
                        }
                    ],
                    "previous_outcomes": [],
                    "repo_usage": {
                        "production_files": [] if is_test_file else [primary_file],
                        "test_files": [primary_file] if is_test_file else [],
                        "observed_symbols": [rule_id],
                    },
                }
                plans.append(sast_plan)
                continue

            clean_rc = rc_id.replace("PKG-", "")
            # Infer ecosystem from package prefix if present (e.g. 'pip:Django' -> 'PyPI')
            pkg_eco = state.ecosystem
            if ":" in clean_rc:
                prefix = clean_rc.split(":", 1)[0].lower()
                if prefix in ("pip", "pypi", "python"):
                    pkg_eco = "PyPI"
                elif prefix in ("npm", "node"):
                    pkg_eco = "npm"

            advisories = advisory_search(
                query=clean_rc, package=clean_rc, ecosystem=pkg_eco, limit=3
            )
            if not advisories:
                # Query distinct packages from findings only if different from root cause
                other_pkgs = {
                    f_obj.package
                    for f_obj in findings_objs
                    if f_obj.package and f_obj.package != clean_rc
                }
                for pkg_name in other_pkgs:
                    advisories.extend(
                        advisory_search(
                            query=pkg_name,
                            package=pkg_name,
                            ecosystem=pkg_eco,
                            limit=3,
                        )
                    )
            if not advisories:
                advisories = advisory_search(query=rc_id, package=clean_rc, limit=3)
            advisories = advisories[:3]

            # Delegate to PlannerAgent (F16)
            plan = default_planner_agent.plan_remediation(
                root_cause_id=rc_id,
                findings=findings_objs,
                advisories=advisories,
                ecosystem=pkg_eco,
                is_transitive=not bool(group.get("is_direct", True)),
            )
            plan.campaign_id = _campaign_id(plan)

            local_blast = find_blast_radius(
                package=clean_rc,
                version=findings_objs[0].version if findings_objs else None,
                repo_path=state.repo_path,
                ecosystem=pkg_eco,
            )
            organization_blast: dict[str, Any] = {}
            if _organization_graph_enabled():
                organization_blast = knowledge_server.blast_radius(
                    package=clean_rc,
                    version=findings_objs[0].version if findings_objs else None,
                    ecosystem=pkg_eco,
                )
            graph_context = _merge_blast_radius(local_blast, organization_blast)
            graph_escalated = _apply_graph_governance(plan, graph_context)

            owners = {
                "repository_owner": os.getenv("VULNFLOW_REPOSITORY_OWNER", "unknown"),
                "product_owner": os.getenv("VULNFLOW_PRODUCT_OWNER", "unknown"),
                "required_approver_groups": [
                    group_name.strip()
                    for group_name in os.getenv(
                        "VULNFLOW_APPROVER_GROUPS", "security,developer"
                    ).split(",")
                    if group_name.strip()
                ],
            }
            if recent_runs is None:
                recent_runs = _load_recent_runs_for_planning()
            scan_pkg = (
                clean_rc
                if getattr(plan, "action", None) == RemediationAction.REPLACE
                else (plan.target_package or clean_rc)
            )
            repo_usage = (
                scan_repo_package_usage(
                    state.repo_path,
                    scan_pkg,
                    pkg_eco,
                )
                if default_planner_agent.enable_llm
                and default_planner_agent.enrichment_mode != "off"
                else {}
            )
            plan_contexts[plan.id] = {
                "run_id": state.run_id,
                "current_version": findings_objs[0].version
                if findings_objs
                else "unknown",
                "is_direct": bool(group.get("is_direct", True)),
                "dependency_path": group.get("dependency_chain", []),
                "graph": graph_context,
                "owners": owners,
                "campaign_id": plan.campaign_id,
                "advisories": advisories,
                "previous_outcomes": _previous_plan_outcomes(plan, runs=recent_runs),
                "repo_usage": repo_usage,
            }
            plans.append(plan)
            state.append_audit(
                "GRAPH_RAG_CONTEXT_BUILT",
                "knowledge_server",
                {
                    "plan_id": plan.id,
                    "campaign_id": plan.campaign_id,
                    "blast_radius_tier": graph_context["blast_radius_tier"],
                    "affected_services": len(graph_context["affected_services"]),
                    "affected_repositories": len(graph_context["affected_repos"]),
                    "retrieved_chunks": len(advisories),
                    "previous_outcomes": len(
                        plan_contexts[plan.id]["previous_outcomes"]
                    ),
                    "risk_escalated": graph_escalated,
                },
            )

        triage_by_plan: dict[str, dict[str, Any]] = {}
        if (
            default_planner_agent.enable_llm
            and default_planner_agent.enrichment_mode != "off"
            and plans
        ):
            triage_items: list[dict[str, Any]] = []
            for plan in plans:
                ctx = plan_contexts.get(plan.id, {})
                adv_texts = [
                    f"{a.get('title', '')} {a.get('description', '')}".strip()
                    for a in (ctx.get("advisories") or [])[:2]
                    if isinstance(a, dict)
                ]
                max_cvss = max(
                    (
                        float(a.get("cvss_score", 0.0))
                        for a in (ctx.get("advisories") or [])
                        if isinstance(a, dict)
                    ),
                    default=0.0,
                )
                triage_items.append(
                    {
                        "plan_id": plan.id,
                        "package": (
                            plan.root_cause_id.replace("PKG-", "")
                            if getattr(plan, "action", None) == RemediationAction.REPLACE
                            else (plan.target_package or plan.root_cause_id)
                        ),
                        "cves": [
                            c
                            for a in (ctx.get("advisories") or [])
                            if isinstance(a, dict) and a.get("cve")
                            for c in ([a.get("cve")] if isinstance(a.get("cve"), str) else [])
                        ],
                        "max_cvss": max_cvss,
                        "is_direct": bool(ctx.get("is_direct", True)),
                        "repo_usage": ctx.get("repo_usage") or {},
                        "advisory_summary": " | ".join(adv_texts),
                    }
                )
            triage_by_plan = default_triage_agent.assess_batch(triage_items)
            for plan in plans:
                verdict = triage_by_plan.get(plan.id)
                if verdict:
                    existing_enr = (
                        dict(plan.llm_enrichment)
                        if isinstance(plan.llm_enrichment, dict)
                        else {}
                    )
                    existing_enr["triage"] = verdict
                    if plan_contexts.get(plan.id, {}).get("repo_usage"):
                        existing_enr.setdefault(
                            "repo_usage",
                            plan_contexts[plan.id]["repo_usage"],
                        )
                    plan.llm_enrichment = existing_enr
            if triage_by_plan:
                state.append_audit(
                    "TRIAGE_REACHABILITY_COMPLETED",
                    "triage_agent",
                    {
                        "plans_triaged": len(triage_by_plan),
                        "prod_reachable": sum(
                            1
                            for v in triage_by_plan.values()
                            if v.get("reachability") == "prod_reachable"
                        ),
                        "test_only": sum(
                            1
                            for v in triage_by_plan.values()
                            if v.get("reachability") == "test_only"
                        ),
                    },
                )

        plans = default_planner_agent.enrich_plans_batch(
            plans,
            plan_contexts,
            repo_path=state.repo_path,
        )

        if (
            default_planner_agent.enable_llm
            and default_planner_agent.enrichment_mode != "off"
            and plans
        ):
            secrets_count = sum(
                1
                for g in state.root_cause_groups
                if "secret" in str(g.get("root_cause_id", "")).lower()
            )
            exec_brief = default_planner_agent.synthesize_executive_briefing(
                plans=plans,
                contexts=plan_contexts,
                triage_by_plan=triage_by_plan,
                secrets_count=secrets_count,
                repo_path=state.repo_path,
            )
            if exec_brief:
                state.append_audit(
                    "EXECUTIVE_AI_BRIEF_GENERATED",
                    "planner_agent",
                    exec_brief,
                )

        # Persist one plan event after batch enrichment so reports see final rationale and usage.
        for plan in plans:
            if plan.id in already_audited:
                continue
            state.append_audit(
                "PLAN_FORMULATED",
                "planner_agent",
                {
                    "plan_id": plan.id,
                    "root_cause_id": plan.root_cause_id,
                    "target_package": plan.target_package,
                    "target_version": plan.target_version,
                    "action": plan.action.value
                    if hasattr(plan.action, "value")
                    else str(plan.action),
                    "risk_tier": plan.risk_tier.value
                    if hasattr(plan.risk_tier, "value")
                    else str(plan.risk_tier),
                    "requires_approval": plan.requires_approval,
                    "policy_status": plan.policy_result.status
                    if plan.policy_result
                    else "APPROVED",
                    "ai_rationale": plan.rationale,
                    "llm_enrichment": default_planner_agent.plan_enrichment(plan.id),
                    "campaign_id": plan.campaign_id,
                },
            )

        state.plans = plans
        pending_dep_plans = [p for p in plans if p.requires_approval]
        for detail in coupled_cluster_details(
            pending_dep_plans,
            state.findings,
            state.repo_path,
            default_ecosystem=state.ecosystem,
        ):
            cluster = detail["plans"]
            if all(p.id in already_audited for p in cluster):
                continue
            cluster_ids = [p.id for p in cluster]
            state.append_audit(
                "COUPLED_APPROVAL_BUNDLE_DETECTED",
                "planner_agent",
                {
                    "ecosystem": detail["ecosystem"],
                    "plan_ids": cluster_ids,
                    "packages": [p.target_package or p.root_cause_id for p in cluster],
                    "shared_dependencies": detail["shared_dependencies"],
                    "recommended_command": (
                        f"vulnflow approve --plan-id {','.join(cluster_ids)} "
                        f"--resume --repo {state.repo_path}"
                    ),
                },
            )
        state.append_audit(
            "PLANNER_LLM_ENRICHMENT_SUMMARY",
            "planner_agent",
            default_planner_agent.enrichment_stats(),
        )
        state.append_audit(
            "PLANS_GENERATED", "orchestrator", {"plans_count": len(plans)}
        )
        return state


def _has_verified_open_pr_for_plan(
    state: VulnFlowState,
    plan: RemediationPlan,
    pr_number: Any,
    pr_cache: dict[int, dict[str, Any]],
) -> bool:
    """Confirm a recorded applied PR is still open on GitHub and covers this plan."""
    try:
        resolved_num = int(pr_number)
    except (TypeError, ValueError):
        return False

    if resolved_num not in pr_cache:
        pr_cache[resolved_num] = git_server.pr_get(
            pr_number=resolved_num,
            repo_dir=state.repo_path,
        )
    pr_res = pr_cache[resolved_num]
    status = pr_res.get("status")
    if status == "unconfigured":
        return True
    if status != "ok":
        return False

    pr = pr_res.get("pr")
    if not isinstance(pr, dict):
        return False
    if pr.get("merged") or pr.get("merged_at"):
        return False
    if str(pr.get("state") or "").lower() != "open":
        return False

    plan_key = getattr(plan, "plan_key", None)
    markers = parse_pr_markers(pr.get("body"))
    if markers:
        if plan_key:
            return any(m.get("plan_key") == plan_key for m in markers)
        return True

    head_ref = pr.get("head_ref")
    if head_ref and plan.branch_name and head_ref != plan.branch_name:
        return False
    return True


def approve_node(state: VulnFlowState) -> VulnFlowState:
    """Process approval gates based on assigned risk tiers and human authorizations."""
    state.current_node = "approve"
    with trace_span("orchestrator.node.approve", {"run_id": state.run_id}):
        approved: list[RemediationPlan] = []
        auto_approved: list[RemediationPlan] = []
        manually_approved: list[RemediationPlan] = []
        rejected: list[RemediationPlan] = []
        pending_review: list[RemediationPlan] = []
        newly_requested: list[RemediationPlan] = []
        pr_lookup_cache: dict[int, dict[str, Any]] = {}

        for p in state.plans:
            if p.reconcile_outcome in NON_ACTIONABLE_OUTCOMES:
                if p.reconcile_outcome in {
                    ReconcileOutcome.UNCHANGED.value,
                    ReconcileOutcome.SKIPPED_REJECTED.value,
                    ReconcileOutcome.SKIPPED_CONFLICT.value,
                }:
                    p.requires_approval = False
                continue
            tier_val = (
                p.risk_tier.value if hasattr(p.risk_tier, "value") else str(p.risk_tier)
            )
            approval_status = ""
            approval_result: dict[str, Any] = {}
            if (
                p.requires_approval
                and p.risk_tier not in (RiskTier.AUTO, RiskTier.BLOCKED)
                and not getattr(state, "auto_approve", False)
            ):
                approval_result = global_approval_gate.resolve_plan(state, p)
                approval_status = approval_result.get("status", "")

            if approval_status == "approved" or global_approval_gate.is_approved(
                p.id, repo_path=state.repo_path
            ):
                applied_pr_num = approval_result.get("applied_pr_number") if isinstance(approval_result, dict) else None
                applied_pr_url = approval_result.get("applied_pr_url") if isinstance(approval_result, dict) else None
                if (
                    applied_pr_num
                    and p.reconcile_outcome not in {
                        ReconcileOutcome.UPDATED.value,
                        ReconcileOutcome.RESUMED.value,
                    }
                    and _has_verified_open_pr_for_plan(
                        state, p, applied_pr_num, pr_lookup_cache
                    )
                ):
                    p.reconcile_outcome = ReconcileOutcome.UNCHANGED.value
                    p.existing_pr_number = applied_pr_num
                    p.existing_pr_url = applied_pr_url
                    state.reconcile_outcomes[p.id] = ReconcileOutcome.UNCHANGED.value
                    transition_plan_lifecycle(
                        state,
                        p,
                        PlanLifecycleStatus.PR_OPEN,
                        actor="approval_gate",
                        pr_number=applied_pr_num,
                        reason="Approved plan already has an open PR",
                    )
                    continue
                if applied_pr_num:
                    p.existing_pr_number = None
                    p.existing_pr_url = None
                approved.append(p)
                manually_approved.append(p)
                p.requires_approval = False
                dec = (
                    approval_result.get("decision")
                    if isinstance(approval_result, dict)
                    and isinstance(approval_result.get("decision"), dict)
                    else global_approval_gate.get_decision(
                        p.id, repo_path=state.repo_path
                    )
                ) or {}
                reviewer = str(dec.get("reviewer") or "human-reviewer")
                transition_plan_lifecycle(
                    state,
                    p,
                    PlanLifecycleStatus.APPROVED,
                    actor=reviewer,
                    reason=str(dec.get("reason") or "Approved by reviewer"),
                )
                state.append_audit(
                    "PLAN_MANUALLY_APPROVED",
                    reviewer,
                    {
                        "plan_id": p.id,
                        "target_package": p.target_package,
                        "risk_tier": tier_val,
                        "reviewer": reviewer,
                        "reviewer_group": dec.get("reviewer_group", "security"),
                        "reason": dec.get("reason", "Approved by reviewer"),
                    },
                )
            elif approval_status == "rejected" or global_approval_gate.is_rejected(
                p.id, repo_path=state.repo_path
            ):
                rejected.append(p)
                dec = (
                    approval_result.get("decision")
                    if isinstance(approval_result, dict)
                    and isinstance(approval_result.get("decision"), dict)
                    else global_approval_gate.get_decision(
                        p.id, repo_path=state.repo_path
                    )
                ) or {}
                reviewer = str(dec.get("reviewer") or "human-reviewer")
                transition_plan_lifecycle(
                    state,
                    p,
                    PlanLifecycleStatus.CLOSED_REJECTED,
                    actor=reviewer,
                    reason=str(dec.get("reason") or "Rejected by reviewer"),
                )
                state.append_audit(
                    "PLAN_MANUALLY_REJECTED",
                    reviewer,
                    {
                        "plan_id": p.id,
                        "target_package": p.target_package,
                        "reviewer": reviewer,
                        "reviewer_group": dec.get("reviewer_group", "security"),
                        "reason": dec.get("reason"),
                    },
                )
            elif p.risk_tier == RiskTier.BLOCKED:
                rejected.append(p)
                state.append_audit(
                    "PLAN_BLOCKED",
                    "policy_engine",
                    {
                        "plan_id": p.id,
                        "target_package": p.target_package,
                        "reason": "Blocked by organizational policy",
                    },
                )
            elif (
                not p.requires_approval
                or p.risk_tier == RiskTier.AUTO
                or getattr(state, "auto_approve", False)
            ):
                approved.append(p)
                auto_approved.append(p)
                transition_plan_lifecycle(
                    state,
                    p,
                    PlanLifecycleStatus.APPROVED,
                    actor="policy_engine",
                    reason="Auto-approved by policy",
                )
                state.append_audit(
                    "PLAN_AUTO_APPROVED",
                    "policy_engine",
                    {
                        "plan_id": p.id,
                        "target_package": p.target_package,
                        "risk_tier": tier_val,
                    },
                )
            else:
                pending_review.append(p)
                if not approval_result.get("reused", False):
                    newly_requested.append(p)
                transition_plan_lifecycle(
                    state,
                    p,
                    PlanLifecycleStatus.AWAITING_APPROVAL,
                    actor="policy_engine",
                    reason="Awaiting human security approval",
                )
                state.append_audit(
                    "APPROVAL_REQUESTED",
                    "policy_engine",
                    {
                        "plan_id": p.id,
                        "target_package": p.target_package,
                        "risk_tier": tier_val,
                        "status": "pending_human_approval",
                    },
                )

        # Dispatch a single consolidated digest notification for the run instead of spamming individual pings
        if newly_requested or approved:
            try:
                digest_res = notify_server.send_run_digest(
                    run_id=state.run_id,
                    repo=state.repo_path,
                    approved_plans=[p.to_dict() for p in auto_approved],
                    previously_approved_plans=[p.to_dict() for p in manually_approved],
                    pending_plans=[p.to_dict() for p in newly_requested],
                    channel=os.getenv("VULNFLOW_NOTIFY_CHANNELS", "auto"),
                )
                state.append_audit(
                    "DIGEST_NOTIFICATION_SENT",
                    "notify_server",
                    {
                        "approved_count": len(approved),
                        "auto_approved_count": len(auto_approved),
                        "previously_approved_count": len(manually_approved),
                        "pending_count": len(newly_requested),
                        "channel": digest_res.get("channel"),
                        "email_delivery": digest_res.get("email_delivery"),
                    },
                )
            except Exception as notify_exc:
                logger.warning("Failed to dispatch digest notification: %s", notify_exc)
                state.append_audit(
                    "DIGEST_NOTIFICATION_FAILED",
                    "notify_server",
                    {
                        "approved_count": len(approved),
                        "pending_count": len(newly_requested),
                        "error": str(notify_exc),
                    },
                )

        state.approved_plans = approved
        state.rejected_plans = rejected
        state.pending_approval_plans = pending_review
        state.append_audit(
            "APPROVAL_PROCESSED",
            "orchestrator",
            {
                "approved": len(approved),
                "pending": len(pending_review),
                "rejected": len(rejected),
            },
        )

        approved_exceptions = [
            p for p in approved if p.action == RemediationAction.EXCEPTION
        ]
        if approved_exceptions:
            exc_finding_ids = {
                fid for plan in approved_exceptions for fid in (plan.finding_ids or [])
            }
            exc_cves = sorted(
                {
                    cve
                    for finding in (state.deduped_findings or state.findings)
                    if finding.id in exc_finding_ids
                    for cve in finding.cve
                    if cve
                }
            )
            exc_pkgs = sorted(
                {
                    plan.target_package or plan.root_cause_id
                    for plan in approved_exceptions
                }
            )
            exc_reason = (
                "Approved security exception(s) with no automated fix: "
                + ", ".join(exc_pkgs)
            )
            if state.exception_ticket is None:
                state.exception_ticket = ticket_server.ticket_create(
                    "security_exception",
                    {
                        "run_id": state.run_id,
                        "repo": state.repo_path,
                        "reason": exc_reason,
                        "target_package": ", ".join(exc_pkgs),
                        "cves": exc_cves,
                        "plans": [p.to_dict() for p in approved_exceptions],
                    },
                )
            state.append_audit(
                "EXCEPTION_ACKNOWLEDGED",
                "orchestrator",
                {
                    "plan_ids": [p.id for p in approved_exceptions],
                    "target_packages": exc_pkgs,
                    "ticket": state.exception_ticket,
                },
            )

        patchable_approved = [p for p in approved if is_patchable_plan(p)]
        if not patchable_approved and pending_review:
            state.terminal_status = "pending_approval"
            state.exit_code = 10
            state.blocking_reason = (
                f"{len(pending_review)} remediation plan(s) require human security authorization "
                "before PR creation: target packages are not on corporate pre-approved whitelist."
            )
            # Persist state so run can be resumed upon approval (F21)
            save_run_state(state, repo_path=state.repo_path)
        elif approved_exceptions and not patchable_approved and not pending_review:
            state.terminal_status = "completed"
            state.exit_code = 0
            state.blocking_reason = None
        elif patchable_approved and state.terminal_status == "pending_approval":
            state.terminal_status = "running"
            state.exit_code = 0
            state.blocking_reason = None
        return state


def fix_node(state: VulnFlowState) -> VulnFlowState:
    """Apply remediation in a disposable worktree without changing the caller's checkout."""
    state.current_node = "fix"
    repo = Path(state.repo_path).resolve()
    if not (repo / ".git").exists():
        raise RuntimeError("Repository is not a git checkout")
    with build_server.sandbox.isolated_checkout(repo) as worktree:
        return _fix_checkout(state, worktree.resolve())


def _fix_checkout(state: VulnFlowState, repo_p: Path) -> VulnFlowState:
    with trace_span("orchestrator.node.fix", {"run_id": state.run_id}):
        patches: list[dict[str, Any]] = []
        worktree = str(repo_p)
        base_branch = build_server.sandbox.checkout_revision(repo_p)

        def _create_branch(branch: str) -> None:
            _require_tool_status(
                git_server.git_branch(
                    branch, worktree, base_branch=base_branch,
                    replace_existing=branch in state.created_branches,
                ),
                "created", f"Create branch {branch}",
            )
            if branch not in state.created_branches:
                state.created_branches.append(branch)

        def _apply_dependency_bump(
            p: RemediationPlan, branch_name: str, is_campaign: bool = False
        ) -> dict[str, Any]:
            diff_content = ""
            pkg_target = p.target_package or p.root_cause_id.replace("PKG-", "")
            target_file = "package.json"

            pkg_json = repo_p / "package.json"
            req_txt = repo_p / "requirements.txt"
            pom_xml = repo_p / "pom.xml"
            if any(path.is_symlink() for path in (pkg_json, req_txt, pom_xml)):
                raise RuntimeError("Refusing to modify a symlinked dependency manifest")

            clean_name = pkg_target.split(":")[-1]
            is_npm_explicit = "npm:" in p.root_cause_id or (
                p.target_package and "npm:" in p.target_package
            )
            is_python_explicit = (
                "pip:" in p.root_cause_id
                or "python:" in p.root_cause_id
                or (
                    p.target_package
                    and ("pip:" in p.target_package or "python:" in p.target_package)
                )
            )
            is_maven_explicit = "maven:" in p.root_cause_id or bool(
                p.target_package and "maven:" in p.target_package
            )

            if is_maven_explicit and pom_xml.exists():
                is_maven = True
                is_python = False
            elif is_python_explicit and req_txt.exists():
                is_maven = False
                is_python = True
            elif is_npm_explicit and pkg_json.exists():
                is_maven = False
                is_python = False
            elif req_txt.exists() and not pkg_json.exists():
                is_maven = False
                is_python = True
            elif pom_xml.exists() and not pkg_json.exists() and not req_txt.exists():
                is_maven = True
                is_python = False
            elif pkg_json.exists() and not req_txt.exists():
                is_maven = False
                is_python = False
            else:
                is_maven = False
                pkg_json_content = (
                    pkg_json.read_text(encoding="utf-8") if pkg_json.exists() else ""
                )
                is_python = (
                    f'"{clean_name}"' not in pkg_json_content and req_txt.exists()
                )

            if is_maven and pom_xml.exists():
                if p.action is RemediationAction.REPLACE:
                    raise RuntimeError("Maven dependency replacement requires manual review")
                target_file = "pom.xml"
                try:
                    _, diff_content = MavenAdapter.bump_dependency(
                        pom_xml, pkg_target, p.target_version or "latest"
                    )
                except (OSError, ValueError, KeyError) as exc:
                    logger.warning("MavenAdapter bump failed: %s", exc)
            elif p.action == RemediationAction.REPLACE:
                old_pkg = p.root_cause_id.replace("PKG-", "")
                new_pkg = p.target_package or "replacement"
                if not is_python and pkg_json.exists():
                    target_file = "package.json"
                    try:
                        _, diff_content = NPMAdapter.replace_dependency(
                            pkg_json, old_pkg, new_pkg, p.target_version or "latest"
                        )
                    except (OSError, ValueError, KeyError) as exc:
                        logger.warning("NPMAdapter replace failed: %s", exc)
            elif is_python and req_txt.exists():
                target_file = "requirements.txt"
                try:
                    _, diff_content = PipAdapter.bump_dependency(
                        req_txt, pkg_target, p.target_version or "latest"
                    )
                except (OSError, ValueError, KeyError) as exc:
                    logger.warning("PipAdapter bump failed: %s", exc)
            elif pkg_json.exists():
                target_file = "package.json"
                try:
                    _, diff_content = NPMAdapter.bump_dependency(
                        pkg_json, pkg_target, p.target_version or "latest"
                    )
                except (OSError, ValueError, KeyError) as exc:
                    logger.warning("NPMAdapter bump failed: %s; using patch diff", exc)

            if not diff_content:
                raise RuntimeError(f"No dependency change was produced for {target_file}")

            res = _require_tool_status(
                git_server.git_patch(target_file, diff_content, worktree),
                "applied",
                f"Patch {target_file}",
            )
            state.append_audit(
                "PATCH_APPLIED",
                "git_server",
                {
                    "plan_id": p.id,
                    "branch": branch_name,
                    "file": target_file,
                    "target_version": p.target_version,
                    "campaign": is_campaign,
                },
            )
            return {
                "plan_id": p.id,
                "branch": branch_name,
                "file": target_file,
                "diff": diff_content,
                "result": res,
                "is_campaign": is_campaign,
            }

        def _update_npm_lockfile(branch_patches: list[dict[str, Any]]) -> bool:
            if not any(patch["file"] == "package.json" for patch in branch_patches):
                return False
            update = build_server.npm_update_lock(worktree)
            if update.get("status") in {"missing", "unchanged"}:
                return False
            _require_tool_status(update, "updated", "Update npm lockfile")
            state.append_audit(
                "LOCKFILE_UPDATED", "build_server",
                {"branch": branch_patches[0]["branch"], "file": update["file"]},
            )
            return True

        # Partition plans by remediation type (excluding non-actionable reconciled plans)
        actionable_approved = [
            p
            for p in state.approved_plans
            if p.reconcile_outcome not in NON_ACTIONABLE_OUTCOMES
        ]
        dep_plans = [
            p
            for p in actionable_approved
            if p.action in (RemediationAction.BUMP, RemediationAction.REPLACE)
            and (p.target_version or p.action == RemediationAction.REPLACE)
        ]
        rotate_plans = [
            p for p in actionable_approved if p.action == RemediationAction.ROTATE
        ]
        code_fix_plans = [
            p for p in actionable_approved if p.action == RemediationAction.CODE_FIX
        ]

        def _should_replace_branch(branch: str, target_plans: list[RemediationPlan]) -> bool:
            if branch in state.created_branches:
                return True
            if any(
                pl.reconcile_outcome in {"updated", "resumed"} for pl in target_plans
            ):
                return True
            return git_server.git_has_branch(branch, worktree)

        # Group dependency plans by campaign batching, coupled transitive dependencies,
        # reconciled branch, or isolated per-plan branches.
        dep_branch_groups: dict[str, list[RemediationPlan]] = {}
        if settings.reconcile.campaign_batching:
            unbranched_by_eco: dict[str, list[RemediationPlan]] = {}
            for p in dep_plans:
                if p.branch_name:
                    dep_branch_groups.setdefault(p.branch_name, []).append(p)
                else:
                    eco = infer_plan_ecosystem(p, state.ecosystem)
                    unbranched_by_eco.setdefault(eco, []).append(p)
            multi_eco_campaigns = sum(1 for pls in unbranched_by_eco.values() if len(pls) > 1)
            for eco, eco_plans in unbranched_by_eco.items():
                if len(eco_plans) > 1:
                    eco_suffix = f"{eco.lower()}-" if multi_eco_campaigns > 1 else ""
                    b_name = f"vulnflow/campaign-{eco_suffix}{state.run_id[:8]}"
                else:
                    p0 = eco_plans[0]
                    b_name = f"vulnflow/fix-{p0.root_cause_id.replace(':', '-').replace('PKG-', '')}"
                dep_branch_groups.setdefault(b_name, []).extend(eco_plans)
        else:
            pinned_closure, top_versions = _lockfile_pinned_closures(repo_p)
            lock_closure = {
                pkg: {dep for dep, _ver in pairs}
                for pkg, pairs in pinned_closure.items()
            }
            plans_by_eco: dict[str, list[RemediationPlan]] = {}
            for p in dep_plans:
                eco = infer_plan_ecosystem(p, state.ecosystem)
                plans_by_eco.setdefault(eco, []).append(p)

            multi_eco = len(plans_by_eco) > 1
            for eco, eco_plans in plans_by_eco.items():
                clusters = _find_coupled_plan_clusters(
                    eco_plans,
                    state.findings,
                    lock_closure,
                    pinned_closure=pinned_closure,
                    top_versions=top_versions,
                )
                for cluster in clusters:
                    if len(cluster) == 1:
                        p = cluster[0]
                        if p.branch_name:
                            b_name = p.branch_name
                        elif p.plan_key:
                            b_name = derive_branch_name(p.plan_key, p.root_cause_id)
                        else:
                            b_name = f"vulnflow/fix-{p.root_cause_id.replace(':', '-').replace('PKG-', '')}"
                        dep_branch_groups.setdefault(b_name, []).append(p)
                    else:
                        existing_branches = {p.branch_name for p in cluster if p.branch_name}
                        if len(existing_branches) == 1 and len(cluster) == sum(
                            1 for p in cluster if p.branch_name
                        ):
                            b_name = next(iter(existing_branches))
                        else:
                            digest = hashlib.sha256(
                                ",".join(sorted(pl.id for pl in cluster)).encode("utf-8")
                            ).hexdigest()[:8]
                            eco_suffix = f"{eco.lower()}-" if multi_eco else ""
                            b_name = f"vulnflow/campaign-{eco_suffix}{digest}"
                        dep_branch_groups.setdefault(b_name, []).extend(cluster)
                        state.append_audit(
                            "COUPLED_PLANS_COALESCED",
                            "orchestrator",
                            {
                                "branch": b_name,
                                "ecosystem": eco,
                                "plan_ids": [pl.id for pl in cluster],
                                "packages": [
                                    pl.target_package or pl.root_cause_id for pl in cluster
                                ],
                                "reason": "shared_transitive_or_lockfile_dependency",
                            },
                        )

        for branch_name, branch_dep_plans in dep_branch_groups.items():
            is_campaign = len(branch_dep_plans) > 1 or branch_name.startswith("vulnflow/campaign-")
            _require_tool_status(
                git_server.git_branch(
                    branch_name,
                    worktree,
                    base_branch=base_branch,
                    replace_existing=_should_replace_branch(branch_name, branch_dep_plans),
                ),
                "created",
                f"Create branch {branch_name}",
            )
            if branch_name not in state.created_branches:
                state.created_branches.append(branch_name)
            branch_audit: dict[str, Any] = {"branch": branch_name, "repo": state.repo_path}
            if is_campaign:
                branch_audit["campaign"] = True
            state.append_audit("BRANCH_CREATED", "git_server", branch_audit)

            branch_patches: list[dict[str, Any]] = []
            for p in branch_dep_plans:
                patch_record = _apply_dependency_bump(
                    p, branch_name, is_campaign=is_campaign
                )
                branch_patches.append(patch_record)
                patches.append(patch_record)

            lockfile_updated = _update_npm_lockfile(branch_patches)
            if len(branch_dep_plans) > 1:
                pkgs_str = ", ".join(
                    p.target_package or p.root_cause_id.replace("PKG-", "")
                    for p in branch_dep_plans
                )
                commit_msg = f"fix(deps): campaign remediation for {pkgs_str}"
                commit_file = None
            else:
                p0 = branch_dep_plans[0]
                commit_msg = f"fix(deps): bump {p0.target_package} to {p0.target_version}"
                commit_file = None if lockfile_updated else branch_patches[0]["file"]

            _require_tool_status(
                git_server.git_commit(commit_msg, worktree, file_path=commit_file),
                "committed",
                f"Commit branch {branch_name}",
            )
            commit_audit: dict[str, Any] = {"branch": branch_name, "message": commit_msg}
            if is_campaign:
                commit_audit["campaign"] = True
            state.append_audit("COMMIT_CREATED", "git_server", commit_audit)

            if base_branch:
                git_server.git_checkout(base_branch, worktree)

        # Secret rotation plans
        for p in rotate_plans:
            clean_name = p.root_cause_id.replace(":", "-").replace("PKG-", "")
            branch_name = p.branch_name or f"vulnflow/fix-{clean_name}"
            _require_tool_status(
                git_server.git_branch(
                    branch_name,
                    worktree,
                    base_branch=base_branch,
                    replace_existing=_should_replace_branch(branch_name, [p]),
                ),
                "created",
                f"Create branch {branch_name}",
            )
            if branch_name not in state.created_branches:
                state.created_branches.append(branch_name)
            state.append_audit(
                "BRANCH_CREATED",
                "git_server",
                {"branch": branch_name, "repo": state.repo_path},
            )

            files_map: dict[str, list[dict[str, Any]]] = {}
            for ev in p.evidence or []:
                if isinstance(ev, dict) and ev.get("file_path"):
                    fpath = ev["file_path"]
                    files_map.setdefault(fpath, []).append(ev)

            total_modified = 0
            diff_summaries: list[str] = []

            repo_resolved = repo_p.resolve()
            for file_rel, items in files_map.items():
                rel_path = Path(file_rel)
                target_file_path = repo_resolved / rel_path
                resolved_target = target_file_path.resolve()
                if (
                    rel_path.is_absolute()
                    or not resolved_target.is_relative_to(repo_resolved)
                    or target_file_path.is_symlink()
                ):
                    raise RuntimeError("Refusing to modify a secret finding outside its tracked repository path")

                if target_file_path.exists():
                    try:
                        content = target_file_path.read_text(encoding="utf-8")
                        current_content = content
                        line_offset = 0
                        for item in items:
                            rule_id = item.get("rule_id", "secret")
                            line_no = item.get("line")
                            updated_content, _ = default_secrets_agent.remediate_code(
                                content=current_content,
                                file_suffix=target_file_path.suffix,
                                rule_id=rule_id,
                                line_no=line_no + line_offset if line_no else None,
                            )
                            if updated_content == current_content:
                                logger.warning(
                                    "Secret remediation produced no diff for %s (rule=%s, line=%s)",
                                    file_rel,
                                    rule_id,
                                    line_no,
                                )
                            # Python remediation may prepend an import before subsequent findings.
                            line_offset += updated_content.count("\n") - current_content.count("\n")
                            current_content = updated_content
                        if current_content != content:
                            target_file_path.write_text(
                                current_content, encoding="utf-8"
                            )
                            total_modified += 1
                            diff_summaries.append(
                                f"Migrated {len(items)} credential(s) in {file_rel}"
                            )
                            _require_tool_status(
                                git_server.git_patch(
                                    file_rel,
                                    f"--- {file_rel}\n+++ {file_rel}\nMigrated {len(items)} credentials",
                                    worktree,
                                ),
                                "applied",
                                f"Patch {file_rel}",
                            )
                            state.append_audit(
                                "PATCH_APPLIED",
                                "git_server",
                                {
                                    "plan_id": p.id,
                                    "branch": branch_name,
                                    "file": file_rel,
                                    "action": "rotate",
                                },
                            )
                    except (OSError, ValueError, KeyError) as exc:
                        logger.warning(
                            "Secret rotation file update failed for %s: %s",
                            file_rel,
                            exc,
                        )

            if total_modified > 0:
                commit_msg = (
                    "fix(security): rotate exposed credentials and migrate to env vars"
                )
                _require_tool_status(
                    git_server.git_commit(commit_msg, worktree),
                    "committed",
                    f"Commit branch {branch_name}",
                )
                state.append_audit(
                    "COMMIT_CREATED",
                    "git_server",
                    {"branch": branch_name, "message": commit_msg},
                )

                patches.append(
                    {
                        "plan_id": p.id,
                        "branch": branch_name,
                        "file": ", ".join(files_map.keys()),
                        "diff": "\n".join(diff_summaries)
                        or "--- credentials\n+++ env vars",
                        "result": {"status": "applied", "modified_files": total_modified},
                    }
                )
            else:
                logger.warning(
                    "Secret rotation plan %s produced no file modifications on branch %s; skipping commit",
                    p.id,
                    branch_name,
                )

            if base_branch:
                git_server.git_checkout(base_branch, worktree)

        # SAST / code-level security remediation plans
        prior_patched_plan_ids = {
            str(pt.get("plan_id"))
            for pt in (state.patches or [])
            if isinstance(pt, dict) and pt.get("plan_id")
        }
        sast_fix_started = time.monotonic()
        try:
            sast_llm_budget_s = float(os.getenv("VULNFLOW_SAST_LLM_BUDGET_SECONDS", "240"))
        except ValueError:
            sast_llm_budget_s = 240.0
        for p in code_fix_plans:
            if state.retry_count > 0 and p.id not in prior_patched_plan_ids:
                logger.info(
                    "Skipping SAST code_fix plan %s on retry %d (no patch produced on initial pass)",
                    p.id,
                    state.retry_count,
                )
                continue
            branch_name = (
                p.branch_name
                or (derive_branch_name(p.plan_key, p.root_cause_id) if p.plan_key else "")
                or f"vulnflow/fix-{p.root_cause_id.replace(':', '-').replace('/', '-')[:40]}"
            )
            _require_tool_status(
                git_server.git_branch(
                    branch_name,
                    worktree,
                    base_branch=base_branch,
                    replace_existing=_should_replace_branch(branch_name, [p]),
                ),
                "created",
                f"Create branch {branch_name}",
            )
            if branch_name not in state.created_branches:
                state.created_branches.append(branch_name)
            state.append_audit(
                "BRANCH_CREATED",
                "git_server",
                {"branch": branch_name, "repo": state.repo_path, "action": "code_fix"},
            )

            within_llm_budget = (time.monotonic() - sast_fix_started) < sast_llm_budget_s
            if not within_llm_budget:
                logger.warning(
                    "SAST LLM budget (%.0fs) exhausted; running deterministic codemods only for %s",
                    sast_llm_budget_s,
                    p.id,
                )

            if within_llm_budget and default_fixer_agent.supervisor_enabled():
                fix_result = default_fixer_agent.run_supervisor_remediation(
                    plan=p,
                    repo_path=worktree,
                    branch=branch_name,
                    ecosystem=state.ecosystem,
                )
            else:
                fix_result = None
            if not fix_result:
                fix_result = default_fixer_agent.remediate_sast_finding(
                    plan=p,
                    repo_path=worktree,
                    branch=branch_name,
                    ecosystem=state.ecosystem,
                    allow_llm=within_llm_budget,
                )
            if fix_result:
                mod_files = fix_result.get("modified_files") or (
                    [fix_result["file"]] if fix_result.get("file") else []
                )
                for mf in mod_files:
                    state.append_audit(
                        "PATCH_APPLIED",
                        "code_server",
                        {
                            "plan_id": p.id,
                            "branch": branch_name,
                            "file": mf,
                            "action": "code_fix",
                        },
                    )
                state.append_audit(
                    "COMMIT_CREATED",
                    "git_server",
                    {
                        "branch": branch_name,
                        "message": fix_result.get("rationale", "SAST code fix"),
                    },
                )
                patches.append(
                    {
                        "plan_id": p.id,
                        "branch": branch_name,
                        "file": ", ".join(mod_files) or "source",
                        "diff": fix_result.get("diff") or fix_result.get("rationale", "SAST code fix"),
                        "result": {"status": "applied", "modified_files": len(mod_files)},
                    }
                )
            else:
                logger.warning(
                    "SAST code_fix plan %s produced no modifications on branch %s",
                    p.id,
                    branch_name,
                )

            if base_branch:
                git_server.git_checkout(base_branch, worktree)

        for patch_record in patches:
            patch_record["base_revision"] = base_branch
        state.patches = patches
        state.append_audit(
            "PATCHES_APPLIED", "orchestrator", {"patches_count": len(patches)}
        )
        return state


def test_node(state: VulnFlowState) -> VulnFlowState:
    """Run test suites against patched code in the sandbox with automated refactoring fallback."""
    state.current_node = "test"
    with trace_span("orchestrator.node.test", {"run_id": state.run_id}):
        test_results: list[dict[str, Any]] = []
        tested_branches: dict[str, dict[str, Any]] = {}

        for patch in state.patches:
            branch = patch["branch"]
            if branch in tested_branches:
                test_results.append(tested_branches[branch])
                continue

            res = build_server.build_test(state.repo_path, branch, state.ecosystem)
            is_passed = (
                res.get("passed", False)
                and res.get("build_clean", False)
                and res.get("verification_available", True)
            )
            state.append_audit(
                "BUILD_TEST_EXECUTED",
                "build_server",
                {
                    "branch": branch,
                    "passed": is_passed,
                    "exit_code": res.get("exit_code", 0),
                },
            )

            # Automated Code Refactoring / Self-correction trigger if build or test fails (F20 + Capability 1)
            if not is_passed:
                plan = next(
                    (p for p in state.approved_plans if p.id == patch["plan_id"]), None
                )
                if plan:
                    # 1. Attempt iterative autonomous code refactoring via FixerAgent
                    try:
                        max_refactor_iters = max(
                            1,
                            min(4, int(os.getenv("VULNFLOW_FIXER_MAX_ITERATIONS", "2"))),
                        )
                    except ValueError:
                        max_refactor_iters = 2

                    refactor_history: list[dict[str, Any]] = []
                    codemod_tried = False
                    for _refactor_iter in range(max_refactor_iters):
                        if not codemod_tried:
                            codemod_tried = True
                            if default_fixer_agent.supervisor_enabled():
                                codemod_res = default_fixer_agent.run_supervisor_remediation(
                                    plan=plan,
                                    repo_path=state.repo_path,
                                    branch=branch,
                                    ecosystem=state.ecosystem,
                                    test_output=res.get("output", ""),
                                )
                            else:
                                codemod_res = default_fixer_agent.try_deterministic_codemods(
                                    plan=plan,
                                    repo_path=state.repo_path,
                                    branch=branch,
                                    ecosystem=state.ecosystem,
                                )
                            if codemod_res:
                                state.append_audit(
                                    "CODE_REFACTORING_APPLIED",
                                    "fixer_agent",
                                    {
                                        "plan_id": plan.id,
                                        "branch": branch,
                                        "file": ", ".join(codemod_res.get("modified_files", [])),
                                        "symbol": ", ".join(codemod_res.get("tools", [])),
                                        "rationale": codemod_res.get("rationale"),
                                        "codemod": True,
                                    },
                                )
                                retest_res = build_server.build_test(
                                    state.repo_path, branch, state.ecosystem
                                )
                                retest_passed = (
                                    retest_res.get("passed", False)
                                    and retest_res.get("build_clean", False)
                                    and retest_res.get("verification_available", True)
                                )
                                res = retest_res
                                if retest_passed:
                                    is_passed = True
                                    state.append_audit(
                                        "BUILD_TEST_EXECUTED",
                                        "build_server",
                                        {
                                            "branch": branch,
                                            "passed": True,
                                            "exit_code": retest_res.get("exit_code", 0),
                                            "refactored": True,
                                            "codemod": True,
                                        },
                                    )
                                    break
                        test_output = res.get("output", "")
                        if refactor_history:
                            refactor_res = default_fixer_agent.attempt_code_refactor(
                                plan=plan,
                                test_output=test_output,
                                repo_path=state.repo_path,
                                branch=branch,
                                previous_attempts=refactor_history,
                            )
                        else:
                            refactor_res = default_fixer_agent.attempt_code_refactor(
                                plan=plan,
                                test_output=test_output,
                                repo_path=state.repo_path,
                                branch=branch,
                            )
                        if not refactor_res:
                            break

                        state.append_audit(
                            "CODE_REFACTORING_APPLIED",
                            "fixer_agent",
                            {
                                "plan_id": plan.id,
                                "branch": branch,
                                "file": refactor_res.get("file"),
                                "symbol": refactor_res.get("symbol"),
                                "rationale": refactor_res.get("rationale"),
                                **(
                                    {"llm_usage": refactor_res["llm_usage"]}
                                    if isinstance(refactor_res.get("llm_usage"), dict)
                                    else {}
                                ),
                            },
                        )
                        retest_res = build_server.build_test(
                            state.repo_path, branch, state.ecosystem
                        )
                        retest_passed = (
                            retest_res.get("passed", False)
                            and retest_res.get("build_clean", False)
                            and retest_res.get("verification_available", True)
                        )
                        res = retest_res
                        if retest_passed:
                            is_passed = True
                            state.append_audit(
                                "BUILD_TEST_EXECUTED",
                                "build_server",
                                {
                                    "branch": branch,
                                    "passed": True,
                                    "exit_code": retest_res.get("exit_code", 0),
                                    "refactored": True,
                                },
                            )
                            break

                        refactor_history.append(
                            {
                                "file": refactor_res.get("file"),
                                "old_code": refactor_res.get("old_code"),
                                "new_code": refactor_res.get("new_code"),
                                "error": retest_res.get("output", ""),
                            }
                        )

                    # 2. If refactoring was not applied or test still failed, trigger traditional failure analysis
                    if not is_passed:
                        previous_version = plan.target_version
                        previous_tier = plan.risk_tier
                        default_fixer_agent.analyze_failure_and_correct(
                            plan=plan,
                            test_output=res.get("output", ""),
                            retry_count=state.retry_count,
                            max_retries=state.max_retries,
                        )
                        tier_unchanged = plan.risk_tier == previous_tier
                        res["retry_available"] = (
                            plan.target_version != previous_version
                            or (tier_unchanged and state.retry_count < state.max_retries)
                        )
                        state.append_audit(
                            "SELF_CORRECTION_TRIGGERED",
                            "fixer_agent",
                            {
                                "plan_id": plan.id,
                                "retry_count": state.retry_count,
                                "max_retries": state.max_retries,
                                "escalated": (state.retry_count >= state.max_retries),
                            },
                        )

            safe_result = {key: value for key, value in res.items() if key != "output"}
            if not is_passed and res.get("output"):
                raw_lines = [ln.strip() for ln in str(res["output"]).splitlines() if ln.strip()]
                if raw_lines:
                    safe_result["failure_summary"] = redact_secrets(" | ".join(raw_lines[-3:]))[:300]
            tested_branches[branch] = safe_result
            test_results.append(safe_result)

        state.test_results = test_results
        state.append_audit(
            "BUILD_TEST_COMPLETED", "orchestrator", {"results": test_results}
        )
        return state


def pr_node(state: VulnFlowState) -> VulnFlowState:
    """Open pull requests for verified commits."""
    state.current_node = "pr"
    with trace_span("orchestrator.node.pr", {"run_id": state.run_id}):
        prs: list[dict[str, Any]] = []
        unverified_skipped = 0
        # Group patches by branch to support both single-fix and campaign PRs
        branch_to_patches: dict[str, list[dict[str, Any]]] = {}
        for patch in state.patches:
            branch_to_patches.setdefault(patch["branch"], []).append(patch)

        for branch, b_patches in branch_to_patches.items():
            branch_verifications = [
                result for result in state.verification_results
                if result.get("branch") == branch
            ]
            verification = next(
                (result for result in branch_verifications if result.get("verified") is True),
                {},
            )
            if not verification.get("revision"):
                if branch_verifications:
                    unverified_skipped += 1
                else:
                    state.error = "Verified commit evidence is missing for a remediation branch"
                continue
            branch_plan_ids = {p["plan_id"] for p in b_patches}
            branch_plans = [p for p in state.approved_plans if p.id in branch_plan_ids]
            if not branch_plans:
                state.error = "No approved plan matched the remediation branch"
                continue

            # Confirm registry availability before PR for dependency packages (F14)
            registry_rejected = False
            for plan in branch_plans:
                if (
                    plan.action in (RemediationAction.BUMP, RemediationAction.REPLACE)
                    and plan.target_version
                    and plan.target_package
                ):
                    plan_eco = state.ecosystem
                    if ":" in plan.target_package:
                        prefix = plan.target_package.split(":", 1)[0].lower()
                        if prefix in ("pip", "pypi", "python"):
                            plan_eco = "PyPI"
                        elif prefix in ("npm", "node"):
                            plan_eco = "npm"
                    reg_check = registry_check(
                        plan.target_package, plan.target_version, plan_eco
                    )
                    if not reg_check.get("confirmed", False):
                        logger.warning(
                            "Registry check rejected PR: %s not in registry",
                            plan.target_version,
                        )
                        state.append_audit(
                            "REGISTRY_CHECK_FAILED", "registry_server", reg_check
                        )
                        registry_rejected = True
                        state.error = "Dependency registry did not confirm an intended version"
                        break
            if registry_rejected:
                continue

            # Multi-dependency campaign PR format vs single-plan PR
            repo_id = resolve_repo_id(state.repo_path)
            markers: list[str] = []
            for plan_item in branch_plans:
                if not plan_item.plan_key or not plan_item.fingerprint:
                    assign_plan_identity(plan_item, repo_id=repo_id)
                if plan_item.plan_key and plan_item.fingerprint:
                    markers.append(
                        build_pr_marker(plan_item.plan_key, plan_item.fingerprint, state.run_id)
                    )

            is_campaign = len(branch_plans) > 1 or any(
                p.get("is_campaign") for p in b_patches
            )
            if is_campaign and len(branch_plans) > 1:
                target_pkgs = [
                    p.target_package or p.root_cause_id.replace("PKG-", "")
                    for p in branch_plans
                ]
                pkgs_preview = ", ".join(target_pkgs[:3]) + (
                    " and more" if len(target_pkgs) > 3 else ""
                )
                title = f"fix(deps): campaign remediation for {pkgs_preview} [VulnFlow]"
                pr_body = format_campaign_pr_body(
                    plans=branch_plans,
                    verification=VerificationResult.from_dict(verification),
                    markers=markers or None,
                )
            else:
                plan = branch_plans[0]
                pr_body = format_pr_body(
                    plan=plan,
                    marker=markers[0] if markers else None,
                )
                if plan.action == RemediationAction.ROTATE:
                    clean_sec = (plan.target_package or plan.root_cause_id).replace(
                        "secret:", ""
                    )
                    title = f"fix(security): rotate {clean_sec} and migrate to environment variable [VulnFlow]"
                elif plan.action == RemediationAction.CODE_FIX:
                    clean_rule = (plan.target_package or plan.root_cause_id).replace("sast:", "")
                    title = f"fix(security): remediate {clean_rule} source vulnerability [VulnFlow]"
                else:
                    title = f"fix(deps): bump {plan.target_package or 'dependency'} to {plan.target_version or 'secure'} [VulnFlow]"

            same_branch_recs = [
                rec
                for rec in state.reconciliations
                if rec.get("plan_id") in branch_plan_ids
                and (not rec.get("branch") or rec.get("branch") == branch)
            ]
            other_branch_recs = [
                rec
                for rec in state.reconciliations
                if rec.get("plan_id") in branch_plan_ids
                and rec.get("branch")
                and rec.get("branch") != branch
            ]
            if same_branch_recs:
                update_existing = any(
                    rec.get("outcome") == "updated" for rec in same_branch_recs
                )
                expected_remote_sha = next(
                    (
                        rec.get("expected_remote_sha")
                        for rec in same_branch_recs
                        if rec.get("expected_remote_sha")
                    ),
                    None,
                )
                bot_authored_only = all(
                    rec.get("bot_authored_only", True) for rec in same_branch_recs
                )
            elif other_branch_recs:
                # Coalesced plans reconciled under per-plan branches (e.g. vulnflow/fix-npm-express)
                # must inspect the actual campaign target branch rather than reusing another branch's SHA.
                inspect = git_server.git_inspect_remote(
                    branch=branch,
                    repo_dir=state.repo_path,
                )
                if inspect.get("status") == "ok":
                    remote_branch = inspect.get("branch")
                    remote_open_prs = [
                        pr
                        for pr in (inspect.get("pull_requests") or [])
                        if str(pr.get("state") or "").lower() == "open"
                    ]
                    update_existing = bool(remote_open_prs)
                    expected_remote_sha = (
                        (remote_branch or {}).get("sha")
                        if isinstance(remote_branch, dict)
                        else None
                    ) or (
                        remote_open_prs[0].get("head_sha")
                        if remote_open_prs
                        else None
                    )
                    bot_authored_only = bool(inspect.get("bot_authored_only", True))
                else:
                    update_existing = False
                    expected_remote_sha = None
                    bot_authored_only = True
            else:
                update_existing = False
                expected_remote_sha = None
                bot_authored_only = True

            if update_existing or expected_remote_sha:
                pr_res = git_server.pr_create(
                    branch=branch,
                    title=title,
                    body=pr_body,
                    repo_dir=state.repo_path,
                    expected_revision=verification["revision"],
                    update_existing=update_existing,
                    expected_remote_sha=expected_remote_sha,
                    bot_authored_only=bot_authored_only,
                )
            else:
                pr_res = git_server.pr_create(
                    branch=branch,
                    title=title,
                    body=pr_body,
                    repo_dir=state.repo_path,
                    expected_revision=verification["revision"],
                )
            if pr_res.get("status") != "opened" or not pr_res.get("pr_url"):
                state.append_audit(
                    "PR_CREATION_FAILED",
                    "git_server",
                    {
                        "branch": branch,
                        "status": pr_res.get("status"),
                        "error": pr_res.get("error"),
                    },
                )
                state.terminal_status = "error"
                state.exit_code = 1
                state.error = str(
                    pr_res.get("error") or "Pull request creation was not confirmed"
                )
                state.blocking_reason = state.error
                continue
            for plan_item in branch_plans:
                global_approval_gate.record_applied_pr(
                    state,
                    plan_item,
                    pr_res.get("pr_number"),
                    pr_res.get("pr_url"),
                )
            prs.append(pr_res)
            state.append_audit(
                "PR_CREATED",
                "git_server",
                {
                    "pr_number": pr_res.get("pr_number"),
                    "pr_url": pr_res.get("pr_url"),
                    "branch": branch,
                    "title": title,
                    "campaign": is_campaign and len(branch_plans) > 1,
                    "plans_count": len(branch_plans),
                    "updated": bool(pr_res.get("updated")),
                    "existing": bool(pr_res.get("existing")),
                },
            )

        state.pull_requests = prs
        if prs and len(prs) == len(branch_to_patches):
            if any(p.reconcile_outcome == "failed_verify" for p in state.plans):
                state.terminal_status = "failed_verification"
                state.exit_code = 30
            else:
                state.terminal_status = "completed"
                state.exit_code = 0
        elif prs and not state.error and unverified_skipped > 0:
            state.terminal_status = "failed_verification"
            state.exit_code = 30
        else:
            state.terminal_status = "error"
            state.exit_code = 1
            state.blocking_reason = state.error or "No pull request creation was confirmed"
        return state


def verify_node(state: VulnFlowState) -> VulnFlowState:
    """Rescan patched branch and verify finding resolution using VerifierAgent."""
    state.current_node = "verify"
    with trace_span("orchestrator.node.verify", {"run_id": state.run_id}):
        if state.mode == "report":
            assessment = VerificationResult(
                verified=False,
                rescan_clean=False,
                policy_recheck_passed=True,
                build_success=False,
                tests_passed=False,
                details="Assessment only: no patch, build, or post-fix rescan was executed.",
            )
            state.verification_results = [assessment.to_dict()]
            state.terminal_status = "completed"
            state.exit_code = 0
            state.append_audit(
                "ASSESSMENT_COMPLETED", "verifier_agent", assessment.to_dict()
            )
            return state

        branch_to_plan_ids: dict[str, set[str]] = {}
        branch_to_base_revisions: dict[str, set[str | None]] = {}
        for patch in state.patches:
            branch = patch.get("branch")
            plan_id = patch.get("plan_id")
            if branch and plan_id:
                branch_to_plan_ids.setdefault(str(branch), set()).add(str(plan_id))
                base_revision = patch.get("base_revision")
                branch_to_base_revisions.setdefault(str(branch), set()).add(
                    base_revision if isinstance(base_revision, str) else None
                )

        results: list[dict[str, Any]] = []
        baseline_scans: dict[str, dict[str, Any]] = {}
        baseline_finding_types_set = {finding.type.value for finding in state.findings}
        if any(
            p.action == RemediationAction.CODE_FIX
            or any(
                isinstance(ev, dict)
                and ev.get("type") in {"code_refactor", "deterministic_codemod", "sast_code_fix", "supervisor_remediation"}
                for ev in (p.evidence or [])
            )
            for p in state.approved_plans
        ):
            baseline_finding_types_set.add("sast")
        baseline_finding_types = sorted(baseline_finding_types_set)
        finding_by_id = {finding.id: finding for finding in state.findings}

        def _format_finding_brief(
            pkg: str, version: str, raw_cves: Any, fid: str, file_path: str = ""
        ) -> str:
            cve_list = raw_cves if isinstance(raw_cves, list) else ([raw_cves] if raw_cves else [])
            cves = ", ".join(str(c) for c in cve_list[:3] if c) or fid
            loc = f" in {file_path}" if file_path else ""
            return redact_secrets(f"{pkg}@{version} ({cves}, {fid}){loc}")
        for branch, plan_ids in branch_to_plan_ids.items():
            base_revisions = branch_to_base_revisions[branch]
            base_revision = next(iter(base_revisions)) if len(base_revisions) == 1 else None
            baseline_scan: dict[str, Any] = {}
            if base_revision:
                if base_revision not in baseline_scans:
                    baseline_scans[base_revision] = scan_server.scan_verify(
                        repo=state.repo_path,
                        scanner=state.scanner,
                        branch=base_revision,
                        finding_types=baseline_finding_types,
                    )
                candidate_baseline = baseline_scans[base_revision]
                if candidate_baseline.get("revision") == base_revision:
                    baseline_scan = candidate_baseline
            branch_plans = [plan for plan in state.approved_plans if plan.id in plan_ids]
            finding_ids = {
                finding_id
                for plan in branch_plans
                for finding_id in plan.finding_ids
            }
            branch_findings = [
                finding for finding in state.findings if finding.id in finding_ids
            ]
            branch_tests = [
                result
                for result in state.test_results
                if result.get("branch") == branch
            ]
            branch_scan_findings: list[dict[str, Any]] = []
            ver_res = default_verifier_agent.verify_remediation(
                repo_path=state.repo_path,
                plans=branch_plans,
                before_findings=branch_findings,
                test_results=branch_tests,
                ecosystem=state.ecosystem,
                scanner=state.scanner,
                branch=branch,
                baseline_scan=baseline_scan,
                findings_out=branch_scan_findings,
            )
            result_dict: dict[str, Any] = {"branch": branch, **ver_res.to_dict()}
            remaining_set = set(ver_res.remaining_finding_ids or [])
            unresolved_ids = sorted(finding_ids & remaining_set)
            if unresolved_ids:
                result_dict["unresolved_finding_details"] = [
                    _format_finding_brief(
                        finding_by_id[fid].package,
                        finding_by_id[fid].version,
                        finding_by_id[fid].cve,
                        fid,
                        finding_by_id[fid].location.file_path if finding_by_id[fid].location else "",
                    )
                    if fid in finding_by_id
                    else fid
                    for fid in unresolved_ids[:10]
                ]
                repo_root_p = Path(state.repo_path)
                pkg_json_p = repo_root_p / "package.json"
                if pkg_json_p.is_file() and not pkg_json_p.is_symlink():
                    try:
                        pkg_data = json.loads(pkg_json_p.read_text(encoding="utf-8"))
                    except (OSError, ValueError, TypeError):
                        pkg_data = {}
                    direct_manifest_deps = {
                        str(k).lower()
                        for sec in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
                        if isinstance(pkg_data.get(sec), dict)
                        for k in pkg_data[sec]
                    }
                    approved_direct = {
                        _bare_pkg_name(pl.target_package or pl.root_cause_id)
                        for pl in branch_plans
                    }
                    unresolved_pkgs = {
                        _bare_pkg_name(finding_by_id[fid].package)
                        for fid in unresolved_ids
                        if fid in finding_by_id
                    } - {""}
                    if unresolved_pkgs and direct_manifest_deps:
                        lock_closure = _lockfile_dependency_closure(repo_root_p)
                        holding_parents = sorted(
                            dep
                            for dep in direct_manifest_deps - approved_direct
                            if unresolved_pkgs & lock_closure.get(dep, set())
                        )
                        if holding_parents:
                            result_dict["holding_direct_dependencies"] = holding_parents[:10]
                            hint = (
                                "Unresolved transitive finding(s) are also pinned in lockfile by "
                                f"unapproved direct dependencies: {', '.join(holding_parents[:6])}."
                            )
                            result_dict["details"] = (
                                f"{result_dict['details']} {hint}".strip()
                                if result_dict.get("details")
                                else hint
                            )
            if ver_res.new_finding_ids:
                scan_by_id = {
                    str(item.get("id")): item
                    for item in branch_scan_findings
                    if isinstance(item, dict) and item.get("id")
                }
                result_dict["new_finding_details"] = [
                    _format_finding_brief(
                        str(scan_by_id[fid].get("package") or "unknown"),
                        str(scan_by_id[fid].get("version") or "?"),
                        scan_by_id[fid].get("cve"),
                        fid,
                        str((scan_by_id[fid].get("location") or {}).get("file_path") or "")
                        if isinstance(scan_by_id[fid].get("location"), dict)
                        else "",
                    )
                    if fid in scan_by_id
                    else fid
                    for fid in ver_res.new_finding_ids[:10]
                ]
            if (
                not ver_res.verified
                and ver_res.scan_complete
                and ver_res.tests_passed
                and ver_res.build_success
                and ver_res.policy_recheck_passed
                and state.mode in {"pr", "dry-run"}
                and state.retry_count < state.max_retries
                and (ver_res.new_finding_ids or (ver_res.remaining_finding_ids is not None and bool(finding_ids & set(ver_res.remaining_finding_ids))))
            ):
                plans_by_id = {p.id: p for p in state.plans}
                retried_any = False
                for plan in branch_plans:
                    if plan.action != RemediationAction.BUMP or not plan.target_version:
                        continue
                    tried = set(state.tried_versions.get(plan.id, []))
                    tried.add(plan.target_version)
                    state.tried_versions[plan.id] = sorted(tried)
                    next_version = default_fixer_agent.suggest_verify_retry(
                        plan,
                        branch_scan_findings,
                        new_finding_ids=ver_res.new_finding_ids,
                        unresolved_finding_ids=unresolved_ids,
                        tried_versions=tried,
                        ecosystem=state.ecosystem,
                    )
                    if next_version:
                        prev_version = plan.target_version
                        plan.target_version = next_version
                        plan.rationale = (
                            f"{plan.rationale}\n\n"
                            f"🔄 Verify Retry #{state.retry_count + 1}: {prev_version} failed post-fix scan "
                            f"({ver_res.details}). Advancing target version to {next_version}."
                        )
                        mirrored = plans_by_id.get(plan.id)
                        if mirrored is not None and mirrored is not plan:
                            mirrored.target_version = next_version
                            mirrored.rationale = plan.rationale
                        state.append_audit(
                            "VERIFY_RETRY_TRIGGERED",
                            "fixer_agent",
                            {
                                "plan_id": plan.id,
                                "branch": branch,
                                "previous_version": prev_version,
                                "next_version": next_version,
                                "new_findings": len(ver_res.new_finding_ids),
                                "unresolved_findings": len(unresolved_ids),
                            },
                        )
                        retried_any = True
                if retried_any:
                    result_dict["retry_available"] = True
            results.append(result_dict)
            state.append_audit(
                "RESCAN_EXECUTED", "scan_server",
                {"branch": branch, "revision": ver_res.revision, "success": ver_res.scan_complete},
            )
            for plan in branch_plans:
                plan.verification = ver_res
            for plan in state.plans:
                if plan.id in plan_ids:
                    plan.verification = ver_res

        state.verification_results = results
        verified = bool(results) and all(result["verified"] for result in results)

        # Strict invariant: missing or failed evidence is never reported as success (F22)
        if not verified and state.terminal_status != "pending_approval":
            state.terminal_status = "failed_verification"
            state.exit_code = 30
            details = "; ".join(
                result["details"] or "verification failed" for result in results
            ) or "No patched branch was available for verification"
            state.blocking_reason = f"Verification failed: {details}"
            state.append_audit(
                "VERIFICATION_FAILED",
                "verifier_agent",
                {"branches": state.verification_results, "details": details},
            )
        else:
            if state.terminal_status not in ("pending_approval", "blocked_policy"):
                state.terminal_status = (
                    "completed" if state.mode == "dry-run" else "verified"
                )
                state.exit_code = 0
                state.blocking_reason = None
            state.append_audit("VERIFICATION_COMPLETED", "verifier_agent", {
                "branches": state.verification_results
            })

        return state


def exception_node(state: VulnFlowState) -> VulnFlowState:
    """Escalate policy-blocked findings by opening an exception ticket."""
    state.current_node = "exception"
    with trace_span("orchestrator.node.exception", {"run_id": state.run_id}):
        # Determine specific blocking root causes
        reasons: list[str] = []

        # Check for test/build failures
        failed_tests = [
            r
            for r in state.test_results
            if not r.get("build_clean", True) or not r.get("passed", True)
        ]
        if failed_tests:
            fail_outputs = [
                r.get("output", "").strip() for r in failed_tests if r.get("output")
            ]
            first_err = (
                fail_outputs[0].splitlines()[0]
                if fail_outputs and fail_outputs[0]
                else "Non-zero test exit code"
            )
            reasons.append(
                f"Automated test suite failed ({len(failed_tests)} test run(s) failed): {first_err}"
            )

        # Check for banned or license-denied packages
        banned = [
            p
            for p in state.plans
            if p.policy_result
            and p.policy_result.status
            in (PolicyStatus.BANNED.value, PolicyStatus.LICENSE_DENIED.value)
        ]
        if banned:
            banned_pkgs = ", ".join(p.target_package or p.root_cause_id for p in banned)
            reasons.append(f"Organizational policy banned package(s): {banned_pkgs}")

        # Check for unapproved plans
        if not state.approved_plans and not reasons:
            reasons.append(
                "No remediation plans were approved for automatic execution."
            )

        blocking_reason = (
            " | ".join(reasons)
            if reasons
            else "Remediation blocked by automated policy safety gate."
        )
        state.blocking_reason = blocking_reason

        cve_list = sorted({cve for f in state.findings for cve in f.cve if cve})
        target_pkgs = sorted({p.target_package or p.root_cause_id for p in state.plans})
        pkg_summary = ", ".join(target_pkgs) if target_pkgs else "dependencies"

        ticket = ticket_server.ticket_create(
            "security_exception",
            {
                "run_id": state.run_id,
                "repo": state.repo_path,
                "reason": blocking_reason,
                "target_package": pkg_summary,
                "cves": cve_list,
                "plans": [p.to_dict() for p in state.plans],
            },
        )
        state.exception_ticket = ticket
        state.pull_requests = []  # Invariant: unapproved fix never opens PR
        state.terminal_status = "blocked_policy"
        state.exit_code = 20
        state.append_audit(
            "EXCEPTION_ESCALATED",
            "orchestrator",
            {"reason": blocking_reason, "ticket": ticket},
        )
        return state
