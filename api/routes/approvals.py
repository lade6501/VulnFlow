"""
api/routes/approvals.py
API endpoints for listing and submitting human approval or rejection of plans.
"""

from __future__ import annotations

import html
import json
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from api.security import ApiSecurityError, validate_repo_path
from vulnflow.contracts.approval import (
    ApprovalDecisionResponse,
    ApprovalStatus,
    PendingApprovalListResponse,
    PendingApprovalResponse,
)
from vulnflow.core.approval_tokens import (
    ApprovalTokenError,
    is_remote_repo_slug,
    is_token_consumed,
    mark_token_consumed,
    verify_email_action_token,
)
from vulnflow.mcp_servers.external import github_mcp_bridge
from vulnflow.orchestrator.approval import global_approval_gate, load_run_state
from vulnflow.orchestrator.graph import run_workflow
from vulnflow.reporting.markdown import write_markdown_report
from vulnflow.store.run_store import default_run_store
from vulnflow.store.supabase_store import SupabaseStore, SupabaseStoreError

logger = logging.getLogger("vulnflow.api.approvals")


def _created_at_iso(value: Any) -> str | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        timestamp = float(value) / 1000 if value > 10_000_000_000 else float(value)
        return datetime.fromtimestamp(timestamp, tz=UTC).isoformat()
    return value if isinstance(value, str) and value else None


def _same_repo(left: str, right: str) -> bool:
    if is_remote_repo_slug(left) or is_remote_repo_slug(right):
        return left.strip() == right.strip()
    try:
        return Path(left).resolve() == Path(right).resolve()
    except (OSError, RuntimeError, ValueError):
        return False


def _finding_map(state_data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Index findings from complete snapshots and legacy root-cause-only checkpoints."""
    findings: dict[str, dict[str, Any]] = {}
    sources: list[Any] = list(state_data.get("findings") or [])
    for group in state_data.get("root_cause_groups") or []:
        if isinstance(group, dict):
            sources.extend(group.get("findings") or [])
    for finding in sources:
        if isinstance(finding, dict) and finding.get("id"):
            findings[str(finding["id"])] = finding
    return findings


def _pending_from_saved_runs(
    runs: list[dict[str, Any]],
) -> list[PendingApprovalResponse]:
    """Recover active queue items from the same persisted evidence used by the Runs UI."""
    pending: list[PendingApprovalResponse] = []
    observed: set[tuple[str, str]] = set()

    # Runs are newest-first. Once a repo/plan occurrence is observed, an older pending
    # run for the same deterministic plan ID must not resurrect a completed item.
    for run in runs:
        snapshot = run.get("evidence_snapshot")
        if not isinstance(snapshot, dict):
            continue
        repo = str(snapshot.get("repo_path") or run.get("repo_path") or "workspace")
        try:
            repo = validate_repo_path(repo)
        except ApiSecurityError:
            continue
        plans = snapshot.get("plans") or []
        pending_plans = snapshot.get("pending_approval_plans") or []
        pending_ids = {
            str(plan.get("id"))
            for plan in pending_plans
            if isinstance(plan, dict) and plan.get("id")
        }
        all_plans = [plan for plan in plans if isinstance(plan, dict)]
        by_id = {str(plan.get("id")): plan for plan in all_plans if plan.get("id")}
        for plan in pending_plans:
            if isinstance(plan, dict) and plan.get("id"):
                by_id.setdefault(str(plan["id"]), plan)

        findings = _finding_map(snapshot)
        patches = {
            str(patch.get("plan_id")): patch
            for patch in snapshot.get("patches") or []
            if isinstance(patch, dict) and patch.get("plan_id")
        }

        for plan_id, plan in by_id.items():
            key = (repo, plan_id)
            if key in observed:
                continue
            observed.add(key)
            if run.get("terminal_status") != "pending_approval" or plan_id not in pending_ids:
                continue

            linked_findings = [
                findings[str(finding_id)]
                for finding_id in plan.get("finding_ids") or []
                if str(finding_id) in findings
            ]
            current_version = next(
                (str(finding.get("version")) for finding in linked_findings if finding.get("version")),
                "unknown",
            )
            policy = plan.get("policy_result") or {}
            reason = policy.get("reason") if isinstance(policy, dict) else None
            evidence = plan.get("evidence") or []
            evidence_diff = next(
                (
                    str(item.get("diff"))
                    for item in evidence
                    if isinstance(item, dict) and item.get("diff")
                ),
                "",
            )
            patch_diff = str((patches.get(plan_id) or {}).get("diff") or "")
            pending.append(
                PendingApprovalResponse(
                    id=plan_id,
                    repo=repo,
                    target_package=plan.get("target_package")
                    or plan.get("root_cause_id")
                    or "unknown",
                    current_version=current_version,
                    proposed_version=plan.get("target_version") or "N/A",
                    action=str(plan.get("action") or "unknown").upper(),
                    risk_tier=str(plan.get("risk_tier") or "review").upper(),
                    reason=reason or "Requires human security review.",
                    rationale=str(plan.get("rationale") or ""),
                    diff=patch_diff or evidence_diff,
                    required_groups=["security"],
                    created_at=_created_at_iso(run.get("created_at")),
                )
            )
    return pending


def _is_pending_locally(plan_id: str, repo_path: str) -> bool:
    """Check the disk ledger without querying or altering the shared approval cache."""
    ledger_path = Path(repo_path) / ".vulnflow" / "approvals.json"
    try:
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        request_id = ledger.get("plan_links", {}).get(plan_id)
        request = ledger.get("requests", {}).get(request_id)
        if request is not None:
            expires_at = request.get("expires_at")
            return request.get("status") == "pending" and (
                not expires_at or datetime.fromisoformat(expires_at).timestamp() > datetime.now(UTC).timestamp()
            )
        decisions = ledger.get("decisions", {})
        return plan_id not in decisions and not any(
            decisions.get(key, {}).get("approved", False) for key in ("all", "*")
        )
    except FileNotFoundError:
        return True
    except (OSError, ValueError, TypeError, AttributeError):
        logger.warning("Could not interpret a local approval ledger")
        return False


def _index_run_plan_context(
    runs: list[dict[str, Any]],
) -> dict[str, dict[str, str]]:
    """Index current_version and diff by plan_id from persisted run snapshots."""
    context: dict[str, dict[str, str]] = {}
    for run in runs:
        snapshot = run.get("evidence_snapshot")
        if not isinstance(snapshot, dict):
            continue
        findings = _finding_map(snapshot)
        patches = {
            str(patch.get("plan_id")): patch
            for patch in snapshot.get("patches") or []
            if isinstance(patch, dict) and patch.get("plan_id")
        }
        for plan in snapshot.get("plans") or []:
            if not isinstance(plan, dict) or not plan.get("id"):
                continue
            pid = str(plan["id"])
            if pid in context:
                continue
            linked = [
                findings[str(fid)]
                for fid in plan.get("finding_ids") or []
                if str(fid) in findings
            ]
            current_version = next(
                (str(f.get("version")) for f in linked if f.get("version")),
                "",
            )
            evidence_diff = next(
                (
                    str(item.get("diff"))
                    for item in plan.get("evidence") or []
                    if isinstance(item, dict) and item.get("diff")
                ),
                "",
            )
            patch_diff = str((patches.get(pid) or {}).get("diff") or "")
            context[pid] = {
                "current_version": current_version,
                "diff": patch_diff or evidence_diff,
            }
    return context


def get_approval_queue(
    repo_path: str | None = None,
) -> PendingApprovalListResponse:
    """List pending plans from Supabase when configured, or local fallback when offline."""
    pending: list[PendingApprovalResponse] = []
    seen_ids: set[tuple[str, str]] = set()
    queue = PendingApprovalListResponse()
    records: list[dict[str, Any]] = []

    store = SupabaseStore.from_env()
    if store:
        queue.organization_slug = store.config.organization_slug
        try:
            records = store.list_pending(repo_path)
            queue.supabase_status = "checked"
        except SupabaseStoreError:
            logger.warning("Could not read the configured Supabase approval queue")
            queue.supabase_status = "unavailable"

        runs = default_run_store.list_runs(limit=5000)
        if repo_path:
            runs = [
                run for run in runs
                if isinstance(run.get("repo_path"), str) and _same_repo(run["repo_path"], repo_path)
            ]
        queue.recorded_pending_runs = sum(
            1 for run in runs if run.get("terminal_status") == "pending_approval"
        )
        plan_context = _index_run_plan_context(runs)

        for record in records:
            plan_id = record.get("plan_id")
            repo = record.get("repository_key") or repo_path or "workspace"
            key = (repo, str(plan_id))
            if not plan_id or key in seen_ids:
                continue
            seen_ids.add(key)
            extra = plan_context.get(str(plan_id), {})
            pending.append(
                PendingApprovalResponse(
                    id=str(plan_id),
                    approval_request_id=record.get("approval_request_id"),
                    repo=repo,
                    target_package=record.get("target_package")
                    or record.get("root_cause_id")
                    or "unknown",
                    current_version=record.get("current_version")
                    or extra.get("current_version")
                    or "unknown",
                    proposed_version=record.get("target_version") or "N/A",
                    action=str(record.get("action", "BUMP")).upper(),
                    risk_tier=str(record.get("risk_tier", "REVIEW")).upper(),
                    reason=record.get("policy_reason") or "Requires human security review.",
                    rationale=record.get("rationale") or "",
                    diff=record.get("diff") or extra.get("diff") or "",
                    required_groups=record.get("required_groups") or [],
                    satisfied_groups=record.get("satisfied_groups") or [],
                    created_at=record.get("created_at"),
                )
            )
        queue.plans = pending
        return queue

    # Offline / test fallback when Supabase is not configured
    runs = default_run_store.list_runs(limit=5000)
    if repo_path:
        runs = [
            run for run in runs
            if isinstance(run.get("repo_path"), str) and _same_repo(run["repo_path"], repo_path)
        ]
    pending_runs = [run for run in runs if run.get("terminal_status") == "pending_approval"]
    queue.recorded_pending_runs = len(pending_runs)
    for item in _pending_from_saved_runs(runs):
        key = (item.repo, item.id)
        if key in seen_ids or not _is_pending_locally(item.id, item.repo):
            continue
        seen_ids.add(key)
        pending.append(item)

    # 3. Include older checkpoints that predate complete run snapshots.
    search_dirs = [Path(repo_path or ".").resolve() / ".vulnflow"]
    for run in pending_runs:
        raw_repo = run.get("repo_path")
        if isinstance(raw_repo, str):
            try:
                search_dirs.append(Path(validate_repo_path(raw_repo)) / ".vulnflow")
            except ApiSecurityError:
                continue

    for s_dir in dict.fromkeys(search_dirs):
        p_state_f = s_dir / "pending_state.json"
        if p_state_f.exists():
            try:
                with open(p_state_f, "r", encoding="utf-8") as fp:
                    st_data = json.load(fp)
                target_repo = validate_repo_path(st_data.get("repo_path", str(s_dir.parent)))
                if repo_path and not _same_repo(target_repo, repo_path):
                    continue
                state_findings = _finding_map(st_data)
                for p_dict in st_data.get("pending_approval_plans", []):
                    p_id = p_dict.get("id")
                    key = (target_repo, p_id)
                    if (
                        p_id
                        and key not in seen_ids
                        and _is_pending_locally(p_id, target_repo)
                    ):
                        seen_ids.add(key)
                        diff_snippet = ""
                        ev_list = p_dict.get("evidence", [])
                        if ev_list and isinstance(ev_list[0], dict):
                            diff_snippet = ev_list[0].get("diff", "")
                        policy_reason = (
                            p_dict.get("policy_result", {}).get("reason")
                            if p_dict.get("policy_result")
                            else None
                        )
                        installed_version = next(
                            (
                                str(state_findings[str(finding_id)].get("version"))
                                for finding_id in p_dict.get("finding_ids", [])
                                if str(finding_id) in state_findings
                                and state_findings[str(finding_id)].get("version")
                            ),
                            "unknown",
                        )
                        pending.append(
                            PendingApprovalResponse(
                                id=p_id,
                                repo=target_repo,
                                target_package=p_dict.get("target_package")
                                or p_dict.get("root_cause_id")
                                or "unknown",
                                current_version=p_dict.get("installed_version")
                                or installed_version,
                                proposed_version=p_dict.get("target_version")
                                or "N/A",
                                action=str(p_dict.get("action", "UNKNOWN")).upper(),
                                risk_tier=str(
                                    p_dict.get("risk_tier", "REVIEW")
                                ).upper(),
                                reason=policy_reason
                                or "Requires human security review.",
                                rationale=p_dict.get("rationale") or "",
                                diff=diff_snippet,
                            )
                        )
            except (OSError, ApiSecurityError, json.JSONDecodeError, TypeError, AttributeError) as exc:
                logger.debug("Could not read pending state file %s: %s", p_state_f, exc)

    queue.plans = pending
    return queue


def list_pending_approvals(repo_path: str | None = None) -> list[PendingApprovalResponse]:
    return get_approval_queue(repo_path).plans


def _resume_after_approval(
    *,
    effective_repo: str,
    plan_ids: List[str],
    run_id: Optional[str] = None,
    git_ref: Optional[str] = None,
) -> Dict[str, Any]:
    """Resume execution locally or dispatch GitHub Actions workflow after approval."""
    target_run_id = run_id
    if not target_run_id and plan_ids:
        target_run_id = global_approval_gate.get_resolution(plan_ids[0]).get("run_id")

    if is_remote_repo_slug(effective_repo):
        workflow_id = (
            os.getenv("VULNFLOW_GITHUB_RESUME_WORKFLOW", "").strip()
            or os.getenv("VULNFLOW_RESUME_WORKFLOW", "").strip()
        )
        ref = (
            (git_ref or "").strip()
            or os.getenv("VULNFLOW_GITHUB_RESUME_REF", "main").strip()
            or "main"
        )
        include_inputs = os.getenv(
            "VULNFLOW_GITHUB_RESUME_INCLUDE_INPUTS", ""
        ).strip().lower() in {"1", "true", "yes", "on"}
        dispatch_inputs = (
            {"run_id": target_run_id or "", "plan_ids": ",".join(plan_ids)}
            if include_inputs
            else None
        )
        if workflow_id and "/" in effective_repo:
            owner, repo_name = effective_repo.split("/", 1)
            workflow_dispatch = github_mcp_bridge.trigger_workflow_dispatch(
                owner=owner,
                repo=repo_name,
                workflow_id=workflow_id,
                ref=ref,
                inputs=dispatch_inputs,
            )
            dispatch_status = str(workflow_dispatch.get("status") or "")
            if dispatch_status == "dispatched":
                return {
                    "run_id": target_run_id,
                    "terminal_status": "ci_resume_dispatched",
                    "prs_opened": 0,
                    "resume_mode": "github_workflow_dispatch",
                    "workflow_dispatch": workflow_dispatch,
                }
            logger.warning(
                "GitHub Actions workflow_dispatch did not start (%s/%s workflow=%s ref=%s): %s",
                owner,
                repo_name,
                workflow_id,
                ref,
                workflow_dispatch,
            )
            return {
                "run_id": target_run_id,
                "terminal_status": "approved_awaiting_ci",
                "prs_opened": 0,
                "resume_mode": (
                    "github_workflow_dispatch_unconfigured"
                    if dispatch_status == "unconfigured"
                    else "github_workflow_dispatch_failed"
                ),
                "workflow_dispatch": workflow_dispatch,
            }
        return {
            "run_id": target_run_id,
            "terminal_status": "approved_awaiting_ci",
            "prs_opened": 0,
            "resume_mode": "deferred_to_ci",
            "workflow_dispatch": None,
        }

    saved_state = load_run_state(repo_path=effective_repo, run_id=target_run_id)
    if not saved_state:
        return {
            "run_id": target_run_id,
            "terminal_status": None,
            "prs_opened": None,
            "resume_mode": None,
            "workflow_dispatch": None,
        }

    resumed_state = run_workflow(saved_state)
    default_run_store.save_run(resumed_state)
    if SupabaseStore.from_env() is None:
        try:
            reports_dir = Path(".vulnflow/reports")
            reports_dir.mkdir(parents=True, exist_ok=True)
            write_markdown_report(
                resumed_state, reports_dir / f"report_{resumed_state.run_id}.md"
            )
        except Exception as exc:  # noqa: BLE001 - reporting must not undo a recorded decision
            logger.warning("Could not write updated report on resumption: %s", exc)
    return {
        "run_id": resumed_state.run_id,
        "terminal_status": resumed_state.terminal_status,
        "prs_opened": len(resumed_state.pull_requests),
        "resume_mode": "local",
        "workflow_dispatch": None,
    }


def submit_approval(
    plan_id: str,
    approved: bool,
    reviewer: str = "security-lead",
    reviewer_group: str = "security",
    reason: str = "Approved via API",
    repo_path: str = ".",
    resume: bool = True,
) -> ApprovalDecisionResponse:
    """Record an approval or rejection decision and optionally resume workflow."""
    effective_repo = _resolve_effective_repo(repo_path)

    aggregate_approved = global_approval_gate.record_decision(
        plan_id=plan_id,
        approved=approved,
        reviewer=reviewer,
        reviewer_group=reviewer_group,
        reason=reason,
        repo_path=effective_repo,
    )

    aggregate_status = (
        ApprovalStatus.APPROVED
        if aggregate_approved
        else (ApprovalStatus.REJECTED if not approved else ApprovalStatus.PENDING)
    )
    run_id: str | None = None
    terminal_status: str | None = None
    prs_opened: int | None = None

    if aggregate_approved and resume:
        resumed = _resume_after_approval(
            effective_repo=effective_repo,
            plan_ids=[plan_id],
        )
        run_id = resumed["run_id"]
        terminal_status = resumed["terminal_status"]
        prs_opened = resumed["prs_opened"]

    return ApprovalDecisionResponse(
        plan_id=plan_id,
        approved=approved,
        status=aggregate_status,
        reviewer=reviewer,
        reviewer_group=reviewer_group,
        reason=reason,
        run_id=run_id,
        terminal_status=terminal_status,
        prs_opened=prs_opened,
    )


def _resolve_effective_repo(repo_path: str) -> str:
    if is_remote_repo_slug(repo_path):
        return repo_path.strip()
    effective_repo = repo_path
    if SupabaseStore.from_env() is None and effective_repo in (".", "workspace"):
        for cand in (Path("../fake-vuln-repo"), Path("fake-vuln-repo")):
            if (cand / ".vulnflow" / "pending_state.json").exists():
                return str(cand)
    return effective_repo


def _validate_email_repo_target(raw_repo: str) -> tuple[str, bool]:
    """Allow either a strict local workspace path or a validated owner/repo CI slug."""
    if is_remote_repo_slug(raw_repo):
        return raw_repo.strip(), True
    return validate_repo_path(raw_repo), False


def validate_approval_repo_target(raw_repo: str) -> str:
    """Validate an approval target repository (local workspace path or owner/repo slug)."""
    target, _ = _validate_email_repo_target(raw_repo)
    return target


def submit_batch_approval(
    *,
    plan_ids: List[str],
    approved: bool,
    reviewer: str = "security-lead",
    reviewer_group: str = "security",
    reason: str = "Approved via Email Digest",
    repo_path: str = ".",
    run_id: Optional[str] = None,
    git_ref: Optional[str] = None,
    resume: bool = True,
) -> Dict[str, Any]:
    """Record decisions for a batch of plans and resume locally or via GitHub Actions."""
    effective_repo = _resolve_effective_repo(repo_path)
    results: List[Dict[str, Any]] = []
    any_aggregate_approved = False

    for pid in plan_ids:
        aggregate_approved = global_approval_gate.record_decision(
            plan_id=pid,
            approved=approved,
            reviewer=reviewer,
            reviewer_group=reviewer_group,
            reason=reason,
            repo_path=effective_repo,
        )
        if aggregate_approved:
            any_aggregate_approved = True
        status = (
            ApprovalStatus.APPROVED.value
            if aggregate_approved
            else (ApprovalStatus.REJECTED.value if not approved else ApprovalStatus.PENDING.value)
        )
        results.append({"plan_id": pid, "status": status, "approved": approved})

    resumed_run_id = run_id
    terminal_status: Optional[str] = None
    prs_opened = 0
    resume_mode: Optional[str] = None
    workflow_dispatch: Optional[Dict[str, Any]] = None

    if any_aggregate_approved and resume:
        resumed = _resume_after_approval(
            effective_repo=effective_repo,
            plan_ids=plan_ids,
            run_id=run_id,
            git_ref=git_ref,
        )
        resumed_run_id = resumed["run_id"] or resumed_run_id
        terminal_status = resumed["terminal_status"]
        prs_opened = resumed["prs_opened"] or 0
        resume_mode = resumed["resume_mode"]
        workflow_dispatch = resumed["workflow_dispatch"]

    return {
        "decisions": results,
        "count": len(results),
        "approved": approved,
        "reviewer": reviewer,
        "reviewer_group": reviewer_group,
        "run_id": resumed_run_id,
        "terminal_status": terminal_status,
        "prs_opened": prs_opened,
        "resume_mode": resume_mode,
        "workflow_dispatch": workflow_dispatch,
    }


def _wrap_action_page(title: str, body_html: str) -> str:
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1.0'>"
        f"<title>{html.escape(title)}</title></head>"
        "<body style='margin:0;padding:32px 16px;background:#f1f5f9;"
        "font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;color:#0f172a;'>"
        "<div style='max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #cbd5e1;"
        "border-radius:10px;overflow:hidden;box-shadow:0 2px 8px rgba(15,23,42,0.06);'>"
        "<div style='background:#0f172a;padding:18px 24px;color:#ffffff;'>"
        "<div style='font-size:11px;text-transform:uppercase;letter-spacing:0.08em;color:#38bdf8;font-weight:700;'>"
        "VulnFlow Control Plane</div>"
        f"<h1 style='margin:4px 0 0 0;font-size:18px;'>{html.escape(title)}</h1>"
        "</div>"
        f"<div style='padding:22px 24px;'>{body_html}</div>"
        "</div></body></html>"
    )


def render_email_action_confirmation_html(token: str) -> tuple[int, str]:
    """Render a Gmail-scanner-safe confirmation form on GET without mutating any state."""
    try:
        claims = verify_email_action_token(token)
        validated_repo, _ = _validate_email_repo_target(str(claims.get("repo_path", ".")))
    except (ApprovalTokenError, ApiSecurityError) as exc:
        return 401 if isinstance(exc, ApprovalTokenError) else 422, _wrap_action_page(
            "Invalid or Expired Approval Link",
            f"<p style='color:#991b1b;font-size:14px;'>{html.escape(str(exc))}</p>",
        )

    if is_token_consumed(str(claims.get("jti", "")), repo_path=validated_repo):
        return 409, _wrap_action_page(
            "Approval Link Already Used",
            "<p style='color:#475569;font-size:14px;'>This email approval link has already been submitted. "
            "Check the VulnFlow dashboard for the latest run status.</p>",
        )

    action = str(claims["action"])
    plan_ids: List[str] = [str(p) for p in claims["plan_ids"]]
    reviewer = str(claims["reviewer"])
    reviewer_group = str(claims["reviewer_group"])
    run_id = str(claims.get("run_id", ""))

    pending_by_id = {
        p.id: p for p in list_pending_approvals(repo_path=validated_repo)
    }

    rows = []
    for pid in plan_ids:
        item = pending_by_id.get(pid)
        pkg = html.escape(item.target_package if item else pid)
        ver = html.escape(item.proposed_version if item else "")
        tier = html.escape(item.risk_tier if item else "REVIEW")
        desc = f" &rarr; <code>{ver}</code> ({tier})" if ver else ""
        checkbox = (
            f"<input type='checkbox' name='plan_id' value='{html.escape(pid, quote=True)}' checked "
            "style='margin-right:8px;'>"
            if action == "review"
            else f"<input type='hidden' name='plan_id' value='{html.escape(pid, quote=True)}'>"
        )
        rows.append(
            "<li style='padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:13px;'>"
            f"<label style='display:flex;align-items:center;cursor:pointer;'>{checkbox}"
            f"<span><strong>{pkg}</strong>{desc} "
            f"<span style='color:#64748b;font-size:11px;font-family:monospace;'>[{html.escape(pid)}]</span>"
            "</span></label></li>"
        )

    if action == "review":
        buttons_html = (
            "<button type='submit' name='decision' value='approve' "
            "style='padding:10px 18px;margin-right:8px;background:#059669;color:#fff;border:none;"
            "border-radius:6px;font-size:13px;font-weight:700;cursor:pointer;'>Approve Selected</button>"
            "<button type='submit' name='decision' value='reject' "
            "style='padding:10px 18px;background:#dc2626;color:#fff;border:none;"
            "border-radius:6px;font-size:13px;font-weight:700;cursor:pointer;'>Reject Selected</button>"
        )
        heading = f"Review &amp; Select Plans ({len(plan_ids)})"
    elif action == "approve":
        buttons_html = (
            "<input type='hidden' name='decision' value='approve'>"
            "<button type='submit' "
            "style='padding:10px 18px;background:#059669;color:#fff;border:none;"
            f"border-radius:6px;font-size:13px;font-weight:700;cursor:pointer;'>Confirm Approve ({len(plan_ids)})</button>"
        )
        heading = f"Confirm Approval ({len(plan_ids)} plan(s))"
    else:
        buttons_html = (
            "<input type='hidden' name='decision' value='reject'>"
            "<button type='submit' "
            "style='padding:10px 18px;background:#dc2626;color:#fff;border:none;"
            f"border-radius:6px;font-size:13px;font-weight:700;cursor:pointer;'>Confirm Reject ({len(plan_ids)})</button>"
        )
        heading = f"Confirm Rejection ({len(plan_ids)} plan(s))"

    body = (
        f"<p style='font-size:13px;color:#334155;margin-top:0;'>Run: <code>{html.escape(run_id)}</code> &bull; "
        f"Reviewer: <strong>{html.escape(reviewer)}</strong> ({html.escape(reviewer_group)})</p>"
        "<form method='POST' action='/api/approvals/email-action'>"
        f"<input type='hidden' name='token' value='{html.escape(token, quote=True)}'>"
        "<ul style='list-style:none;margin:12px 0;padding:0;border:1px solid #cbd5e1;border-radius:6px;"
        f"max-height:320px;overflow-y:auto;'>{''.join(rows)}</ul>"
        "<label style='display:block;font-size:12px;font-weight:600;color:#475569;margin:12px 0 6px 0;'>"
        "Reason / Audit Note (optional)</label>"
        "<input type='text' name='reason' placeholder='Authorized via Email Digest' "
        "style='width:100%;box-sizing:border-box;padding:8px 10px;border:1px solid #cbd5e1;"
        "border-radius:6px;font-size:13px;margin-bottom:16px;'>"
        f"<div>{buttons_html}</div>"
        "</form>"
    )
    return 200, _wrap_action_page(heading, body)


def execute_email_action(
    *,
    token: str,
    decision: Optional[str] = None,
    selected_plan_ids: Optional[List[str]] = None,
    reason: Optional[str] = None,
) -> tuple[int, Dict[str, Any], str]:
    """Verify a signed email token on POST, enforce scope/replay protection, and record decisions."""
    try:
        claims = verify_email_action_token(token)
        validated_repo, _ = _validate_email_repo_target(str(claims.get("repo_path", ".")))
    except ApprovalTokenError as exc:
        return 401, {"error": str(exc)}, _wrap_action_page(
            "Invalid or Expired Approval Link",
            f"<p style='color:#991b1b;'>{html.escape(str(exc))}</p>",
        )
    except ApiSecurityError as exc:
        return 422, {"error": str(exc)}, _wrap_action_page(
            "Invalid Repository Path",
            f"<p style='color:#991b1b;'>{html.escape(str(exc))}</p>",
        )

    jti = str(claims.get("jti", ""))
    if is_token_consumed(jti, repo_path=validated_repo):
        return 409, {"error": "Approval token has already been used"}, _wrap_action_page(
            "Approval Link Already Used",
            "<p style='color:#475569;'>This approval action has already been recorded.</p>",
        )

    token_action = str(claims["action"]).lower()
    if token_action in ("approve", "reject"):
        final_decision = token_action
    else:
        final_decision = (decision or "").lower().strip()
        if final_decision not in ("approve", "reject"):
            return 422, {"error": "Decision must be 'approve' or 'reject'"}, _wrap_action_page(
                "Invalid Decision",
                "<p style='color:#991b1b;'>Please select Approve or Reject.</p>",
            )

    allowed_ids = [str(p) for p in claims["plan_ids"]]
    if selected_plan_ids:
        unauthorized = [pid for pid in selected_plan_ids if pid not in allowed_ids]
        if unauthorized:
            return 403, {"error": "Selected plans exceed signed token scope"}, _wrap_action_page(
                "Unauthorized Plan Selection",
                "<p style='color:#991b1b;'>Selected plans do not match the signed token.</p>",
            )
        target_ids = list(dict.fromkeys(selected_plan_ids))
    else:
        target_ids = allowed_ids

    approved_flag = final_decision == "approve"
    clean_reason = (reason or "").strip() or (
        "Authorized via Email Digest" if approved_flag else "Rejected via Email Digest"
    )
    mark_token_consumed(jti, int(claims["exp"]), repo_path=validated_repo)

    batch_res = submit_batch_approval(
        plan_ids=target_ids,
        approved=approved_flag,
        reviewer=str(claims["reviewer"]),
        reviewer_group=str(claims["reviewer_group"]),
        reason=clean_reason,
        repo_path=validated_repo,
        run_id=str(claims.get("run_id") or "") or None,
        git_ref=str(claims.get("git_ref") or "") or None,
        resume=True,
    )

    verb = "Approved" if approved_flag else "Rejected"
    resume_mode = batch_res.get("resume_mode")
    if resume_mode == "github_workflow_dispatch":
        status_line = (
            "<p style='font-size:13px;color:#0f172a;'>GitHub Actions resume workflow triggered "
            f"(<code>{html.escape(str(batch_res.get('terminal_status')))}</code>).</p>"
        )
    elif resume_mode in ("github_workflow_dispatch_unconfigured", "github_workflow_dispatch_failed"):
        dispatch_info = batch_res.get("workflow_dispatch") or {}
        detail = (
            dispatch_info.get("reason")
            or dispatch_info.get("error")
            or batch_res.get("terminal_status")
            or "unknown"
        )
        status_line = (
            "<p style='font-size:13px;color:#b45309;'>Approval recorded, but GitHub Actions "
            "resume workflow did <strong>not</strong> start "
            f"(<code>{html.escape(str(detail))}</code>). Check <code>GITHUB_TOKEN</code> and "
            "<code>VULNFLOW_GITHUB_RESUME_WORKFLOW</code> on the server.</p>"
        )
    elif resume_mode == "deferred_to_ci":
        status_line = (
            "<p style='font-size:13px;color:#334155;'>Approval recorded for remote CI repository; "
            "remediation will resume on the next GitHub Actions run.</p>"
        )
    elif batch_res.get("terminal_status"):
        status_line = (
            f"<p style='font-size:13px;color:#334155;'>Workflow status: "
            f"<strong>{html.escape(str(batch_res.get('terminal_status')))}</strong> "
            f"(PRs opened: {batch_res.get('prs_opened', 0)})</p>"
        )
    else:
        status_line = ""
    result_html = _wrap_action_page(
        f"{verb} {batch_res['count']} Plan(s)",
        f"<p style='font-size:14px;color:#065f46;'>Recorded <strong>{verb.lower()}</strong> decision for "
        f"<strong>{batch_res['count']}</strong> plan(s) by <code>{html.escape(str(claims['reviewer']))}</code> "
        f"({html.escape(str(claims['reviewer_group']))}).</p>{status_line}",
    )
    return 200, batch_res, result_html
