"""
src/vulnflow/orchestrator/reconcile.py
Reconciles remediation plans with GitHub branch and PR state before approval or patching.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional

from vulnflow.config import settings
from vulnflow.contracts.remediation_plan import (
    PlanLifecycleStatus,
    ReconcileOutcome,
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.mcp_servers.git_server import git_server
from vulnflow.observability.tracing import trace_span
from vulnflow.orchestrator.approval import (
    global_approval_gate,
    sync_approvals_with_github,
    transition_plan_lifecycle,
)
from vulnflow.orchestrator.identity import (
    assign_plan_identity,
    derive_branch_name,
    derive_campaign_key,
    infer_plan_ecosystem,
    parse_pr_marker,
    parse_pr_markers,
    resolve_repo_id,
)

logger = logging.getLogger("vulnflow.orchestrator.reconcile")

NON_ACTIONABLE_OUTCOMES = frozenset(
    {
        ReconcileOutcome.UNCHANGED.value,
        ReconcileOutcome.SKIPPED_REJECTED.value,
        ReconcileOutcome.SKIPPED_CONFLICT.value,
        ReconcileOutcome.FAILED_VERIFY.value,
        ReconcileOutcome.ERROR.value,
    }
)


def is_patchable_plan(plan: RemediationPlan) -> bool:
    """Return True when a plan generates code/dependency changes on a branch."""
    if plan.reconcile_outcome in NON_ACTIONABLE_OUTCOMES:
        return False
    if plan.action in (RemediationAction.BUMP, RemediationAction.REPLACE):
        return bool(plan.target_version or plan.action == RemediationAction.REPLACE)
    return plan.action in (RemediationAction.ROTATE, RemediationAction.CODE_FIX)


def _parse_iso_datetime(raw: Optional[str]) -> Optional[datetime]:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _is_within_cooldown(
    pr: Dict[str, Any],
    *,
    cooldown_days: float,
    now: Optional[datetime] = None,
) -> bool:
    if cooldown_days <= 0:
        return False
    closed_dt = _parse_iso_datetime(pr.get("closed_at") or pr.get("updated_at"))
    if closed_dt is None:
        return True
    ref_now = now or datetime.now(UTC)
    return (ref_now - closed_dt) < timedelta(days=cooldown_days)


def _pr_sort_key(pr: Dict[str, Any]) -> int:
    try:
        return int(pr.get("pr_number") or 0)
    except (TypeError, ValueError):
        return 0


def _summarize_reconcile_outcomes(outcomes: Dict[str, str]) -> Optional[str]:
    if not outcomes:
        return None
    values = set(outcomes.values())
    priority = (
        ReconcileOutcome.ERROR.value,
        ReconcileOutcome.FAILED_VERIFY.value,
        ReconcileOutcome.UPDATED.value,
        ReconcileOutcome.RESUMED.value,
        ReconcileOutcome.CREATED.value,
        ReconcileOutcome.SKIPPED_CONFLICT.value,
        ReconcileOutcome.SKIPPED_REJECTED.value,
        ReconcileOutcome.UNCHANGED.value,
    )
    for item in priority:
        if item in values:
            return item
    return next(iter(values))


def _decide_plan_outcome(
    plan: RemediationPlan,
    inspect: Dict[str, Any],
    *,
    cooldown_days: float,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Evaluate GitHub branch and PR metadata to select one ReconcileOutcome."""
    branch = plan.branch_name or ""
    prs: List[Dict[str, Any]] = [
        pr for pr in inspect.get("pull_requests", []) if isinstance(pr, dict)
    ]
    branch_info = inspect.get("branch") if isinstance(inspect.get("branch"), dict) else None
    bot_only = bool(inspect.get("bot_authored_only", True))
    default_sha = inspect.get("default_branch_sha")

    open_prs = sorted(
        [pr for pr in prs if str(pr.get("state", "")).lower() == "open"],
        key=_pr_sort_key,
        reverse=True,
    )
    merged_prs = sorted(
        [pr for pr in prs if pr.get("merged") or pr.get("merged_at")],
        key=_pr_sort_key,
        reverse=True,
    )
    closed_unmerged_prs = sorted(
        [
            pr
            for pr in prs
            if str(pr.get("state", "")).lower() == "closed"
            and not (pr.get("merged") or pr.get("merged_at"))
        ],
        key=_pr_sort_key,
        reverse=True,
    )

    if open_prs:
        pr = open_prs[0]
        if branch_info is not None and not bot_only:
            return {
                "outcome": ReconcileOutcome.SKIPPED_CONFLICT.value,
                "pr_number": pr.get("pr_number"),
                "pr_url": pr.get("pr_url"),
                "pr_covers_plan": False,
                "expected_remote_sha": branch_info.get("sha"),
                "bot_authored_only": False,
                "reason": "Open PR branch contains commits not authored by VulnFlow bot",
            }
        pr_body = pr.get("body")
        all_markers = parse_pr_markers(pr_body)
        exact_marker = parse_pr_marker(pr_body, plan_key=plan.plan_key)
        marker = exact_marker or (all_markers[0] if all_markers else None)
        marker_fp = marker.get("fingerprint") if marker else None
        pr_covers_plan = bool(exact_marker) or (not all_markers)
        base_moved = bool(
            default_sha and pr.get("base_sha") and str(pr.get("base_sha")) != str(default_sha)
        )
        if pr_covers_plan and marker_fp == plan.fingerprint and not base_moved:
            return {
                "outcome": ReconcileOutcome.UNCHANGED.value,
                "pr_number": pr.get("pr_number"),
                "pr_url": pr.get("pr_url"),
                "pr_covers_plan": True,
                "expected_remote_sha": (branch_info or {}).get("sha") or pr.get("head_sha"),
                "bot_authored_only": bot_only,
                "reason": "Open PR already matches current plan fingerprint",
            }
        return {
            "outcome": ReconcileOutcome.UPDATED.value,
            "pr_number": pr.get("pr_number"),
            "pr_url": pr.get("pr_url"),
            "pr_covers_plan": pr_covers_plan,
            "expected_remote_sha": (branch_info or {}).get("sha") or pr.get("head_sha"),
            "bot_authored_only": bot_only,
            "reason": (
                "Open PR needs update (fingerprint or base branch changed)"
                if pr_covers_plan
                else "Open PR on branch does not yet include this plan"
            ),
        }

    if merged_prs:
        pr = merged_prs[0]
        marker = parse_pr_marker(pr.get("body"), plan_key=plan.plan_key) or parse_pr_marker(
            pr.get("body")
        )
        marker_fp = marker.get("fingerprint") if marker else None
        if marker_fp is None or marker_fp == plan.fingerprint:
            return {
                "outcome": ReconcileOutcome.FAILED_VERIFY.value,
                "pr_number": pr.get("pr_number"),
                "pr_url": pr.get("pr_url"),
                "merged_sha": pr.get("merge_commit_sha") or pr.get("head_sha"),
                "bot_authored_only": bot_only,
                "reason": "Previous fix PR merged but finding persists on default branch",
            }

    if closed_unmerged_prs:
        pr = closed_unmerged_prs[0]
        marker = parse_pr_marker(pr.get("body"), plan_key=plan.plan_key) or parse_pr_marker(
            pr.get("body")
        )
        marker_fp = marker.get("fingerprint") if marker else None
        if (marker_fp is None or marker_fp == plan.fingerprint) and _is_within_cooldown(
            pr, cooldown_days=cooldown_days, now=now
        ):
            return {
                "outcome": ReconcileOutcome.SKIPPED_REJECTED.value,
                "pr_number": pr.get("pr_number"),
                "pr_url": pr.get("pr_url"),
                "bot_authored_only": bot_only,
                "reason": "Previous PR was closed without merge within rejection cooldown",
            }

    if branch_info is not None:
        if not bot_only:
            return {
                "outcome": ReconcileOutcome.SKIPPED_CONFLICT.value,
                "expected_remote_sha": branch_info.get("sha"),
                "bot_authored_only": False,
                "reason": f"Branch {branch} has commits not authored by VulnFlow bot",
            }
        return {
            "outcome": ReconcileOutcome.RESUMED.value,
            "expected_remote_sha": branch_info.get("sha"),
            "bot_authored_only": True,
            "reason": f"Existing bot-owned branch {branch} has no PR",
        }

    return {
        "outcome": ReconcileOutcome.CREATED.value,
        "bot_authored_only": True,
        "reason": "No existing branch or PR found",
    }


def reconcile_node(
    state: VulnFlowState,
    *,
    now: Optional[datetime] = None,
) -> VulnFlowState:
    """Assign stable identities and reconcile each plan against GitHub PR/branch state."""
    state.current_node = "reconcile"
    with trace_span("orchestrator.node.reconcile", {"run_id": state.run_id}):
        repo_slug = git_server._resolve_repo_slug(state.repo_path)
        repo_id = resolve_repo_id(state.repo_path, repo_slug=repo_slug)

        for plan in state.plans:
            assign_plan_identity(plan, repo_id=repo_id)

        # Synchronize any existing approved/pending approvals with GitHub PR state and TTL first.
        sync_approvals_with_github(
            repo_path=state.repo_path,
            repo_slug=repo_slug,
            now=now,
            run_id=state.run_id,
            state=state,
        )

        if settings.reconcile.campaign_batching:
            dep_plans = [
                p
                for p in state.plans
                if p.action in (RemediationAction.BUMP, RemediationAction.REPLACE)
                and (p.target_version or p.action == RemediationAction.REPLACE)
                and p.risk_tier != RiskTier.BLOCKED
            ]
            dep_plans_by_eco: Dict[str, List[RemediationPlan]] = {}
            for p in dep_plans:
                dep_plans_by_eco.setdefault(
                    infer_plan_ecosystem(p, state.ecosystem), []
                ).append(p)
            for eco_plans in dep_plans_by_eco.values():
                if len(eco_plans) > 1:
                    camp_key = derive_campaign_key(
                        repo_id, [p.plan_key for p in eco_plans if p.plan_key]
                    )
                    camp_branch = derive_branch_name(camp_key, is_campaign=True)
                    for p in eco_plans:
                        p.branch_name = camp_branch

        cooldown_days = settings.reconcile.rejected_cooldown_days
        inspected_by_branch: Dict[str, Dict[str, Any]] = {}
        reconciliations: List[Dict[str, Any]] = []
        outcomes: Dict[str, str] = {}

        for plan in state.plans:
            branch = plan.branch_name or derive_branch_name(
                plan.plan_key or plan.id, plan.root_cause_id
            )
            plan.branch_name = branch

            if branch not in inspected_by_branch:
                inspected_by_branch[branch] = git_server.git_inspect_remote(
                    branch=branch,
                    repo_dir=state.repo_path,
                    repo_slug=repo_slug,
                )
            inspect = inspected_by_branch[branch]
            inspect_status = inspect.get("status")

            if inspect_status == "unconfigured":
                decision: Dict[str, Any] = {
                    "outcome": ReconcileOutcome.CREATED.value,
                    "bot_authored_only": True,
                    "reason": "GitHub remote inspection unavailable",
                }
            elif inspect_status == "error":
                decision = {
                    "outcome": ReconcileOutcome.ERROR.value,
                    "bot_authored_only": False,
                    "reason": inspect.get("error") or "GitHub remote inspection failed",
                }
            else:
                decision = _decide_plan_outcome(
                    plan, inspect, cooldown_days=cooldown_days, now=now
                )

            outcome = str(decision["outcome"])
            pr_covers_plan = bool(decision.get("pr_covers_plan", True))
            reported_pr_num = (
                decision.get("pr_number")
                if (outcome == ReconcileOutcome.UNCHANGED.value or pr_covers_plan)
                else None
            )
            reported_pr_url = (
                decision.get("pr_url")
                if (outcome == ReconcileOutcome.UNCHANGED.value or pr_covers_plan)
                else None
            )
            plan.reconcile_outcome = outcome
            plan.existing_pr_number = reported_pr_num
            plan.existing_pr_url = reported_pr_url
            if outcome == ReconcileOutcome.UNCHANGED.value or (
                outcome == ReconcileOutcome.UPDATED.value and pr_covers_plan
            ):
                if outcome == ReconcileOutcome.UNCHANGED.value:
                    plan.requires_approval = False
                global_approval_gate.record_applied_pr(
                    state,
                    plan,
                    reported_pr_num,
                    reported_pr_url,
                )
            elif outcome == ReconcileOutcome.SKIPPED_REJECTED.value:
                plan.requires_approval = False
                transition_plan_lifecycle(
                    state,
                    plan,
                    PlanLifecycleStatus.CLOSED_REJECTED,
                    pr_number=decision.get("pr_number"),
                    reason="Previous PR closed unmerged within cooldown",
                )
            elif outcome == ReconcileOutcome.SKIPPED_CONFLICT.value:
                plan.requires_approval = False
            elif outcome == ReconcileOutcome.FAILED_VERIFY.value:
                transition_plan_lifecycle(
                    state,
                    plan,
                    PlanLifecycleStatus.FAILED,
                    pr_number=decision.get("pr_number"),
                    reason="Previous fix merged but finding persists",
                )
                # Consumed approval is never reused; create a fresh pending approval for the new attempt.
                plan.requires_approval = True
                if plan.risk_tier == RiskTier.AUTO:
                    plan.risk_tier = RiskTier.REVIEW
                global_approval_gate.resolve_plan(state, plan, now=now)

            outcomes[plan.id] = outcome
            record = {
                "plan_id": plan.id,
                "plan_key": plan.plan_key,
                "fingerprint": plan.fingerprint,
                "branch": branch,
                "outcome": outcome,
                "pr_number": reported_pr_num,
                "pr_url": reported_pr_url,
                "expected_remote_sha": decision.get("expected_remote_sha"),
                "bot_authored_only": bool(decision.get("bot_authored_only", True)),
                "merged_sha": decision.get("merged_sha"),
                "reason": decision.get("reason"),
            }
            reconciliations.append(record)

            state.append_audit(
                "PLAN_RECONCILED",
                "orchestrator",
                {
                    "plan_id": plan.id,
                    "plan_key": plan.plan_key,
                    "fingerprint": plan.fingerprint,
                    "branch": branch,
                    "outcome": outcome,
                    "pr_number": reported_pr_num,
                    "pr_url": reported_pr_url,
                },
            )
            if outcome == ReconcileOutcome.SKIPPED_CONFLICT.value:
                logger.warning(
                    "Skipping branch %s for plan %s: non-bot commit detected",
                    branch,
                    plan.id,
                )
                state.append_audit(
                    "RECONCILE_CONFLICT_SKIPPED",
                    "orchestrator",
                    {
                        "plan_id": plan.id,
                        "plan_key": plan.plan_key,
                        "fingerprint": plan.fingerprint,
                        "branch": branch,
                        "outcome": outcome,
                    },
                )
            elif outcome == ReconcileOutcome.FAILED_VERIFY.value:
                state.append_audit(
                    "RECONCILE_FAILED_VERIFY",
                    "orchestrator",
                    {
                        "plan_id": plan.id,
                        "plan_key": plan.plan_key,
                        "fingerprint": plan.fingerprint,
                        "pr_number": decision.get("pr_number"),
                        "outcome": outcome,
                    },
                )

        state.reconciliations = reconciliations
        state.reconcile_outcomes = outcomes
        state.reconcile_outcome = _summarize_reconcile_outcomes(outcomes)

        if state.reconcile_outcome == ReconcileOutcome.ERROR.value:
            err_msg = next(
                (r.get("reason") for r in reconciliations if r.get("outcome") == ReconcileOutcome.ERROR.value),
                "Failed to reconcile plans with GitHub",
            )
            state.error = str(err_msg)
            state.blocking_reason = state.error

        state.append_audit(
            "RECONCILE_COMPLETED",
            "orchestrator",
            {
                "reconcile_outcome": state.reconcile_outcome,
                "outcomes": outcomes,
            },
        )
        return state
