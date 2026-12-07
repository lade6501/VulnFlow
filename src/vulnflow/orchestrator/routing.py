"""
src/vulnflow/orchestrator/routing.py
Defines conditional routing logic across workflow states based on risk.
"""

from __future__ import annotations

from vulnflow.contracts.policy import PolicyStatus
from vulnflow.contracts.remediation_plan import RemediationAction
from vulnflow.contracts.state import VulnFlowState
from vulnflow.orchestrator.reconcile import is_patchable_plan


def route_after_policy(state: VulnFlowState) -> str:
    """Determine whether to proceed with remediation planning or branch to policy exception."""
    for group in state.root_cause_groups:
        pol = group.get("policy", {})
        if pol.get("status") in (PolicyStatus.BANNED.value, PolicyStatus.LICENSE_DENIED.value):
            # If package has an approved replacement, allow planning to propose replacement (F12)
            if not pol.get("replacement"):
                return "exception"
    return "plan"


def route_after_plan(state: VulnFlowState) -> str:
    """Route plans through cross-run PR reconciliation before approval or report verification."""
    return "reconcile"


def route_after_reconcile(state: VulnFlowState) -> str:
    """Bypass approve/fix/test/pr when plans are unchanged, skipped, or failed verification."""
    outcomes = set(state.reconcile_outcomes.values()) if state.reconcile_outcomes else {
        plan.reconcile_outcome for plan in state.plans if plan.reconcile_outcome
    }
    if state.mode == "report":
        if "failed_verify" in outcomes:
            state.terminal_status = "failed_verification"
            state.exit_code = 30
            state.blocking_reason = (
                "Previous fix PR merged but finding persists on default branch"
            )
            return "end"
        return "verify"

    actionable = {"created", "updated", "resumed"}
    if "error" in outcomes and not outcomes.intersection(actionable):
        state.terminal_status = "error"
        state.exit_code = 1
        return "end"

    if outcomes.intersection(actionable) or not state.plans:
        return "approve"

    if "failed_verify" in outcomes:
        state.terminal_status = "failed_verification"
        state.exit_code = 30
        state.blocking_reason = (
            "Previous fix PR merged but finding persists on default branch"
        )
        return "end"

    state.terminal_status = "completed"
    state.exit_code = 0
    return "end"


def route_after_approve(state: VulnFlowState) -> str:
    """Route after approval evaluation: proceed to fix, pause for review, end if reconciled, or halt."""
    patchable = [plan for plan in state.approved_plans if is_patchable_plan(plan)]
    if not patchable:
        if getattr(state, "pending_approval_plans", None):
            return "pause"
        if state.approved_plans and all(
            plan.action == RemediationAction.EXCEPTION for plan in state.approved_plans
        ):
            state.terminal_status = "completed"
            state.exit_code = 0
            return "end"
        if not state.rejected_plans and state.plans and all(
            plan.reconcile_outcome in {"unchanged", "skipped_rejected", "skipped_conflict"}
            for plan in state.plans
        ):
            state.terminal_status = "completed"
            state.exit_code = 0
            return "end"
        return "exception"
    return "fix"


def route_after_test(state: VulnFlowState) -> str:
    """Route test results to verification, an evidence-backed retry, or escalation."""
    has_failures = any(
        not result.get("build_clean") or not result.get("passed")
        or result.get("verification_available") is False
        for result in state.test_results
    )
    if not has_failures:
        return "verify"

    if any(result.get("verification_available") is False for result in state.test_results):
        return "exception"

    if state.retry_count < state.max_retries and not any(
        result.get("retry_available") is False for result in state.test_results
    ):
        state.retry_count += 1
        return "fix"

    return "exception"


def route_after_verify(state: VulnFlowState) -> str:
    """Retry verification failures with another confirmed version, or open PRs for verified branches."""
    if (
        state.mode in {"pr", "dry-run"}
        and state.verification_results
        and state.retry_count < state.max_retries
        and any(bool(result.get("retry_available", False)) for result in state.verification_results)
    ):
        state.retry_count += 1
        return "fix"
    if state.mode != "pr":
        return "end"
    if state.verification_results and any(
        bool(result.get("verified", False)) for result in state.verification_results
    ):
        return "pr"
    return "end"
