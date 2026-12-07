"""
src/vulnflow/orchestrator/approval.py
Single transition module for single-use human approvals, lifecycle states, and GitHub sync.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from vulnflow.api.events import default_event_bus
from vulnflow.config import settings
from vulnflow.contracts.remediation_plan import PlanLifecycleStatus, RemediationPlan
from vulnflow.contracts.state import VulnFlowState
from vulnflow.core.approval_tokens import is_remote_repo_slug
from vulnflow.mcp_servers.git_server import git_server
from vulnflow.observability.audit_log import audit_logger
from vulnflow.store.supabase_store import (
    SupabaseStore,
    approval_identity,
    log_or_raise,
    plan_fingerprint,
)

logger = logging.getLogger("vulnflow.orchestrator.approval")

_NON_REUSABLE_STATUSES = frozenset({"consumed", "void", "expired", "superseded", "cancelled"})
_PR_URL_NUM_RE = re.compile(r"/pull/(\d+)")


def _parse_iso_dt(raw: Any) -> Optional[datetime]:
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


def _extract_pr_number(pr_number: Any, pr_url: Any) -> Optional[int]:
    if isinstance(pr_number, int) and not isinstance(pr_number, bool):
        return pr_number
    if isinstance(pr_number, str) and pr_number.isdigit():
        return int(pr_number)
    if isinstance(pr_url, str):
        m = _PR_URL_NUM_RE.search(pr_url)
        if m:
            return int(m.group(1))
    return None


def _emit_transition_audit(
    *,
    event_type: str,
    actor: str,
    approval_id: Optional[str],
    plan_id: Optional[str],
    plan_key: Optional[str],
    fingerprint: Optional[str],
    pr_number: Optional[int],
    old_status: Optional[str],
    new_status: str,
    run_id: str = "approval_system",
    state: Optional[VulnFlowState] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    """Write a secret-free approval transition event to state and persistent audit log."""
    payload: Dict[str, Any] = {
        "approval_id": approval_id,
        "plan_id": plan_id,
        "plan_key": plan_key,
        "fingerprint": fingerprint,
        "pr_number": pr_number,
        "old_status": old_status,
        "new_status": new_status,
    }
    if extra:
        payload.update(extra)
    if state is not None:
        state.append_audit(event_type, actor, payload)
    else:
        audit_logger.log(
            run_id=run_id,
            event_type=event_type,
            actor=actor,
            payload=payload,
        )


def transition_plan_lifecycle(
    state: Optional[VulnFlowState],
    plan: RemediationPlan,
    new_status: PlanLifecycleStatus | str,
    *,
    actor: str = "orchestrator",
    pr_number: Optional[int] = None,
    reason: Optional[str] = None,
    repo_path: Optional[str] = None,
) -> None:
    """Update a plan's lifecycle status and write an audit event on every transition."""
    target_status = (
        new_status.value if isinstance(new_status, PlanLifecycleStatus) else str(new_status)
    )
    old_status = getattr(plan, "lifecycle_status", PlanLifecycleStatus.PROPOSED.value)
    if old_status == target_status:
        return
    plan.lifecycle_status = target_status
    payload = {
        "plan_id": plan.id,
        "plan_key": getattr(plan, "plan_key", None),
        "fingerprint": getattr(plan, "fingerprint", None),
        "pr_number": pr_number if pr_number is not None else getattr(plan, "existing_pr_number", None),
        "old_status": old_status,
        "new_status": target_status,
        "reason": reason,
    }
    if state is not None:
        state.append_audit("PLAN_LIFECYCLE_TRANSITION", actor, payload)
    else:
        audit_logger.log(
            run_id="lifecycle_system",
            event_type="PLAN_LIFECYCLE_TRANSITION",
            actor=actor,
            payload=payload,
        )
    store = SupabaseStore.from_env()
    effective_repo = repo_path or (state.repo_path if state is not None else None)
    if store and effective_repo:
        try:
            store.update_plan_lifecycle(
                repo_path=effective_repo,
                plan_id=plan.id,
                lifecycle_status=target_status,
            )
        except Exception as exc:
            log_or_raise(store, "plan lifecycle update", exc)


class ApprovalGate:
    """Single transition module coordinating single-use approvals and GitHub PR sync."""

    def __init__(self, persistence_file: Optional[Path] = None) -> None:
        self._persistence_file = persistence_file or Path(".vulnflow/approvals.json")
        self._lock = threading.RLock()
        self._pending_plans: Dict[str, RemediationPlan] = {}
        self._decisions: Dict[str, Dict[str, Any]] = {}
        self._requests: Dict[str, Dict[str, Any]] = {}
        self._plan_links: Dict[str, str] = {}
        self._remote_results: Dict[str, Dict[str, Any]] = {}
        self._load_persisted()

    @staticmethod
    def _supabase() -> Optional[SupabaseStore]:
        """Resolve configuration lazily so CLI/tests may set environment at runtime."""
        return SupabaseStore.from_env()

    def _resolve_persistence_file(self, repo_path: Optional[str] = None) -> Path:
        if repo_path:
            if is_remote_repo_slug(repo_path):
                slug = repo_path.strip().replace("/", "_")
                return Path(".vulnflow") / "remote_approvals" / f"{slug}.json"
            return Path(repo_path) / ".vulnflow" / "approvals.json"
        return self._persistence_file

    def _load_persisted(self, repo_path: Optional[str] = None) -> None:
        if self._supabase() is not None:
            return
        target_f = self._resolve_persistence_file(repo_path)
        try:
            if target_f.exists():
                with open(target_f, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    loaded_decisions = data.get("decisions", {})
                    if isinstance(loaded_decisions, dict):
                        self._decisions.update(loaded_decisions)
                    loaded_requests = data.get("requests", {})
                    if isinstance(loaded_requests, dict):
                        self._requests.update(loaded_requests)
                    loaded_links = data.get("plan_links", {})
                    if isinstance(loaded_links, dict):
                        self._plan_links.update(loaded_links)
        except Exception as exc:
            logger.debug("Could not load persisted approvals: %s", exc)

    def _save_persisted(self, repo_path: Optional[str] = None) -> None:
        if self._supabase() is not None:
            return
        target_f = self._resolve_persistence_file(repo_path)
        try:
            target_f.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "decisions": self._decisions,
                "requests": self._requests,
                "plan_links": self._plan_links,
            }
            with open(target_f, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
        except Exception as exc:
            logger.debug("Could not save persisted approvals: %s", exc)

    def _find_request_for_plan(self, plan_id: str) -> Optional[Dict[str, Any]]:
        req_id = self._plan_links.get(plan_id)
        if req_id and req_id in self._requests:
            return self._requests[req_id]
        for req in self._requests.values():
            if req.get("plan_id") == plan_id or plan_id in (req.get("linked_plan_ids") or []):
                return req
        return None

    def transition_status(
        self,
        *,
        approval_id: str,
        expected_old_status: str,
        new_status: str,
        actor: str = "orchestrator",
        plan_id: Optional[str] = None,
        merged_sha: Optional[str] = None,
        void_reason: Optional[str] = None,
        reason: Optional[str] = None,
        repo_path: Optional[str] = None,
        run_id: str = "approval_system",
        state: Optional[VulnFlowState] = None,
        now: Optional[datetime] = None,
        extra_audit: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Single atomic entry point for all approval status transitions."""
        ref_now = now or datetime.now(UTC)
        store = self._supabase()
        if store:
            try:
                res = store.transition_approval_status(
                    approval_request_id=approval_id,
                    expected_old_status=expected_old_status,
                    new_status=new_status,
                    merged_sha=merged_sha,
                    void_reason=void_reason,
                    rejected_cooldown_days=settings.reconcile.rejected_cooldown_days,
                )
                if not res.get("transitioned"):
                    return {"transitioned": False, "approval_request_id": approval_id}
                event_map = {
                    "approved": "APPROVAL_GRANTED",
                    "rejected": "APPROVAL_REJECTED",
                    "consumed": "APPROVAL_CONSUMED",
                    "void": "APPROVAL_VOIDED",
                    "expired": "APPROVAL_EXPIRED",
                    "superseded": "APPROVAL_SUPERSEDED",
                }
                _emit_transition_audit(
                    event_type=event_map.get(new_status, "APPROVAL_STATUS_CHANGED"),
                    actor=actor,
                    approval_id=approval_id,
                    plan_id=plan_id,
                    plan_key=res.get("plan_key"),
                    fingerprint=res.get("plan_fingerprint"),
                    pr_number=_extract_pr_number(
                        res.get("applied_pr_number"), res.get("applied_pr_url")
                    ),
                    old_status=expected_old_status,
                    new_status=new_status,
                    run_id=run_id,
                    state=state,
                    extra={
                        "reason": reason or void_reason,
                        "merged_sha": merged_sha or res.get("merged_sha"),
                        "void_reason": void_reason,
                        **(extra_audit or {}),
                    },
                )
                default_event_bus.publish(
                    "approval_changed",
                    entity_type="approval",
                    entity_id=str(plan_id or approval_id),
                    status=new_status,
                    repo=repo_path,
                )
                return res
            except Exception as exc:
                log_or_raise(store, "approval transition", exc)

        with self._lock:
            self._load_persisted(repo_path)
            req = self._requests.get(approval_id)
            if not req or req.get("status") != expected_old_status:
                return {"transitioned": False, "approval_request_id": approval_id}

            req["status"] = new_status
            req["updated_at"] = ref_now.isoformat()
            if new_status == "consumed":
                req["consumed_at"] = ref_now.isoformat()
                if merged_sha:
                    req["merged_sha"] = merged_sha
            elif new_status == "void":
                if void_reason:
                    req["void_reason"] = void_reason
                cooldown_days = settings.reconcile.rejected_cooldown_days
                req["rejected_cooldown_until"] = (
                    ref_now + timedelta(days=cooldown_days)
                ).isoformat()

            linked_ids = list(req.get("linked_plan_ids") or [])
            if req.get("plan_id") and req["plan_id"] not in linked_ids:
                linked_ids.append(req["plan_id"])
            if new_status in _NON_REUSABLE_STATUSES:
                for pid in linked_ids:
                    if pid in self._decisions:
                        self._decisions[pid]["approved"] = False
                        self._decisions[pid]["status"] = new_status

            self._save_persisted(repo_path)

            event_map = {
                "approved": "APPROVAL_GRANTED",
                "rejected": "APPROVAL_REJECTED",
                "consumed": "APPROVAL_CONSUMED",
                "void": "APPROVAL_VOIDED",
                "expired": "APPROVAL_EXPIRED",
                "superseded": "APPROVAL_SUPERSEDED",
            }
            _emit_transition_audit(
                event_type=event_map.get(new_status, "APPROVAL_STATUS_CHANGED"),
                actor=actor,
                approval_id=approval_id,
                plan_id=plan_id or req.get("plan_id"),
                plan_key=req.get("plan_key"),
                fingerprint=req.get("plan_fingerprint"),
                pr_number=_extract_pr_number(
                    req.get("applied_pr_number"), req.get("applied_pr_url")
                ),
                old_status=expected_old_status,
                new_status=new_status,
                run_id=run_id,
                state=state,
                extra={
                    "reason": reason or void_reason,
                    "merged_sha": req.get("merged_sha"),
                    "void_reason": req.get("void_reason"),
                    **(extra_audit or {}),
                },
            )
            default_event_bus.publish(
                "approval_changed",
                entity_type="approval",
                entity_id=str(plan_id or req.get("plan_id") or approval_id),
                status=new_status,
                repo=repo_path,
            )
            return {
                "transitioned": True,
                "approval_request_id": approval_id,
                "old_status": expected_old_status,
                "new_status": new_status,
                "plan_id": plan_id or req.get("plan_id"),
                "plan_key": req.get("plan_key"),
                "plan_fingerprint": req.get("plan_fingerprint"),
                "applied_pr_number": req.get("applied_pr_number"),
                "applied_pr_url": req.get("applied_pr_url"),
                "merged_sha": req.get("merged_sha"),
                "consumed_at": req.get("consumed_at"),
                "void_reason": req.get("void_reason"),
            }

    def submit_for_approval(self, plan: RemediationPlan, repo_path: Optional[str] = None) -> None:
        """Register a plan that requires explicit human review."""
        self._pending_plans[plan.id] = plan
        logger.info("Plan %s submitted for human approval (tier: %s)", plan.id, plan.risk_tier)
        _emit_transition_audit(
            event_type="APPROVAL_REQUESTED",
            actor="orchestrator",
            approval_id=None,
            plan_id=plan.id,
            plan_key=getattr(plan, "plan_key", None),
            fingerprint=plan_fingerprint(plan),
            pr_number=getattr(plan, "existing_pr_number", None),
            old_status=None,
            new_status="pending",
            extra={
                "target_package": plan.target_package,
                "target_version": plan.target_version,
                "risk_tier": str(plan.risk_tier),
            },
        )

    def resolve_plan(
        self,
        state: VulnFlowState,
        plan: RemediationPlan,
        *,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Claim or reuse an active approval request enforcing single-use and fingerprint rules."""
        ref_now = now or datetime.now(UTC)
        ttl_days = settings.reconcile.approval_ttl_days
        cooldown_days = settings.reconcile.rejected_cooldown_days
        fp = plan_fingerprint(plan)
        p_key = getattr(plan, "plan_key", None)
        approval_key = approval_identity(plan, ecosystem=state.ecosystem)

        store = self._supabase()
        if store:
            try:
                result = store.claim_approval(
                    state,
                    plan,
                    ttl_days=ttl_days,
                    rejected_cooldown_days=cooldown_days,
                )
                self._remote_results[plan.id] = result
                for expired_id in result.get("expired_request_ids") or []:
                    _emit_transition_audit(
                        event_type="APPROVAL_EXPIRED",
                        actor="approval_gate",
                        approval_id=str(expired_id),
                        plan_id=plan.id,
                        plan_key=getattr(plan, "plan_key", None),
                        fingerprint=fp,
                        pr_number=getattr(plan, "existing_pr_number", None),
                        old_status="pending_or_approved",
                        new_status="expired",
                        state=state,
                        extra={"reason": "Approval TTL expired"},
                    )
                if result.get("superseded_request_id"):
                    _emit_transition_audit(
                        event_type="APPROVAL_SUPERSEDED",
                        actor="approval_gate",
                        approval_id=str(result["superseded_request_id"]),
                        plan_id=plan.id,
                        plan_key=getattr(plan, "plan_key", None),
                        fingerprint=fp,
                        pr_number=getattr(plan, "existing_pr_number", None),
                        old_status=result.get("superseded_old_status") or "pending",
                        new_status="superseded",
                        state=state,
                        extra={"reason": "Plan fingerprint changed"},
                    )
                if not result.get("reused", False):
                    _emit_transition_audit(
                        event_type="APPROVAL_REQUESTED",
                        actor="approval_gate",
                        approval_id=result.get("approval_request_id"),
                        plan_id=plan.id,
                        plan_key=getattr(plan, "plan_key", None),
                        fingerprint=fp,
                        pr_number=result.get("applied_pr_number"),
                        old_status=None,
                        new_status=str(result.get("status", "pending")),
                        state=state,
                    )
                    default_event_bus.publish(
                        "approval_changed",
                        entity_type="approval",
                        entity_id=plan.id,
                        status=str(result.get("status", "pending")),
                        repo=state.repo_path,
                    )
                return result
            except Exception as exc:
                log_or_raise(store, "approval claim", exc)

        with self._lock:
            self._load_persisted(state.repo_path)

            # 1. Lazy expiration for active requests matching this approval_key or plan_key.
            for req_id, req in list(self._requests.items()):
                if req.get("approval_key") != approval_key and not (
                    p_key and req.get("plan_key") == p_key
                ):
                    continue
                if req.get("status") not in ("pending", "approved"):
                    continue
                exp_dt = _parse_iso_dt(req.get("expires_at"))
                if exp_dt is not None and exp_dt <= ref_now:
                    self.transition_status(
                        approval_id=req_id,
                        expected_old_status=str(req["status"]),
                        new_status="expired",
                        actor="approval_gate",
                        plan_id=plan.id,
                        reason="Approval TTL expired",
                        repo_path=state.repo_path,
                        state=state,
                        now=ref_now,
                    )

            # 2. Check legacy plan_id-only decision (when no request row exists for that ID).
            if plan.id in self._decisions and plan.id not in self._plan_links:
                legacy = self._decisions[plan.id]
                if legacy.get("status") not in _NON_REUSABLE_STATUSES:
                    return {
                        "plan_id": plan.id,
                        "status": "approved" if legacy.get("approved", False) else "rejected",
                        "decision": legacy,
                        "reused": True,
                    }

            # 3. Inspect latest request for this approval_key or plan_key (never reuse consumed/void/expired/superseded).
            candidates = [
                req
                for req in self._requests.values()
                if (
                    req.get("approval_key") == approval_key
                    or (p_key and req.get("plan_key") == p_key)
                )
                and req.get("status") in ("pending", "approved", "rejected")
            ]
            candidates.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
            matched: Optional[Dict[str, Any]] = candidates[0] if candidates else None

            if matched is not None:
                m_status = str(matched.get("status"))
                m_fp = matched.get("plan_fingerprint")
                if m_status == "rejected":
                    decided_dt = _parse_iso_dt(matched.get("decided_at"))
                    cooldown_over = (
                        decided_dt is not None
                        and (ref_now - decided_dt) >= timedelta(days=cooldown_days)
                    )
                    if m_fp and m_fp != fp:
                        self.transition_status(
                            approval_id=str(matched["approval_request_id"]),
                            expected_old_status="rejected",
                            new_status="superseded",
                            actor="approval_gate",
                            plan_id=plan.id,
                            reason="Plan fingerprint changed",
                            repo_path=state.repo_path,
                            state=state,
                            now=ref_now,
                        )
                        matched = None
                    elif cooldown_over:
                        matched = None
                elif m_fp and m_fp != fp:
                    self.transition_status(
                        approval_id=str(matched["approval_request_id"]),
                        expected_old_status=m_status,
                        new_status="superseded",
                        actor="approval_gate",
                        plan_id=plan.id,
                        reason="Plan fingerprint changed",
                        repo_path=state.repo_path,
                        state=state,
                        now=ref_now,
                    )
                    matched = None

            if matched is not None:
                req_id = str(matched["approval_request_id"])
                linked = list(matched.get("linked_plan_ids") or [])
                if plan.id not in linked:
                    linked.append(plan.id)
                matched["linked_plan_ids"] = linked
                matched["plan_id"] = plan.id
                self._plan_links[plan.id] = req_id
                self._save_persisted(state.repo_path)
                return {
                    "approval_request_id": req_id,
                    "plan_id": plan.id,
                    "approval_key": approval_key,
                    "plan_key": matched.get("plan_key") or getattr(plan, "plan_key", None),
                    "plan_fingerprint": matched.get("plan_fingerprint") or fp,
                    "status": matched.get("status"),
                    "applied_pr_number": matched.get("applied_pr_number"),
                    "applied_pr_url": matched.get("applied_pr_url"),
                    "expires_at": matched.get("expires_at"),
                    "reused": True,
                    "decision": matched.get("decision"),
                }

            # 4. Create a fresh pending approval request.
            new_id = f"APR-{uuid.uuid4().hex[:12]}"
            expires_at = (ref_now + timedelta(days=ttl_days)).isoformat()
            new_req: Dict[str, Any] = {
                "approval_request_id": new_id,
                "approval_key": approval_key,
                "plan_key": getattr(plan, "plan_key", None),
                "plan_fingerprint": fp,
                "plan_id": plan.id,
                "linked_plan_ids": [plan.id],
                "repository_key": state.repo_path,
                "status": "pending",
                "expires_at": expires_at,
                "created_at": ref_now.isoformat(),
                "updated_at": ref_now.isoformat(),
                "applied_pr_number": None,
                "applied_pr_url": None,
                "merged_sha": None,
                "consumed_at": None,
                "void_reason": None,
                "decision": None,
            }
            self._requests[new_id] = new_req
            self._plan_links[plan.id] = new_id
            self._pending_plans[plan.id] = plan
            self._save_persisted(state.repo_path)
            _emit_transition_audit(
                event_type="APPROVAL_REQUESTED",
                actor="approval_gate",
                approval_id=new_id,
                plan_id=plan.id,
                plan_key=getattr(plan, "plan_key", None),
                fingerprint=fp,
                pr_number=None,
                old_status=None,
                new_status="pending",
                state=state,
                extra={
                    "target_package": plan.target_package,
                    "target_version": plan.target_version,
                    "risk_tier": str(plan.risk_tier),
                },
            )
            default_event_bus.publish(
                "approval_changed",
                entity_type="approval",
                entity_id=plan.id,
                status="pending",
                repo=state.repo_path,
            )
            return {
                "approval_request_id": new_id,
                "plan_id": plan.id,
                "approval_key": approval_key,
                "plan_key": getattr(plan, "plan_key", None),
                "plan_fingerprint": fp,
                "status": "pending",
                "applied_pr_number": None,
                "applied_pr_url": None,
                "expires_at": expires_at,
                "reused": False,
                "decision": None,
            }

    def record_applied_pr(
        self,
        state: Optional[VulnFlowState],
        plan: RemediationPlan,
        pr_number: Optional[int],
        pr_url: Optional[str],
        *,
        repo_path: Optional[str] = None,
    ) -> None:
        """Record applied PR metadata on the active approval and mark plan lifecycle pr_open."""
        resolved_num = _extract_pr_number(pr_number, pr_url)
        if resolved_num is not None:
            plan.existing_pr_number = resolved_num
        if pr_url:
            plan.existing_pr_url = pr_url

        effective_repo = repo_path or (state.repo_path if state is not None else None)
        store = self._supabase()
        if store and effective_repo:
            try:
                remote_res = self._remote_results.get(plan.id) or {}
                store.record_applied_pr(
                    repo_path=effective_repo,
                    plan_id=plan.id,
                    pr_number=resolved_num,
                    pr_url=pr_url,
                    approval_request_id=remote_res.get("approval_request_id"),
                )
            except Exception as exc:
                log_or_raise(store, "applied PR record", exc)

        with self._lock:
            self._load_persisted(effective_repo)
            req = self._find_request_for_plan(plan.id)
            if req is not None and req.get("status") == "approved":
                if resolved_num is not None:
                    req["applied_pr_number"] = resolved_num
                if pr_url:
                    req["applied_pr_url"] = pr_url
                req["updated_at"] = datetime.now(UTC).isoformat()
                self._save_persisted(effective_repo)

        transition_plan_lifecycle(
            state,
            plan,
            PlanLifecycleStatus.PR_OPEN,
            actor="git_server",
            pr_number=resolved_num,
            reason="Pull request linked to remediation plan",
            repo_path=effective_repo,
        )

    def record_decision(
        self,
        plan_id: str,
        approved: bool,
        reviewer: str = "security-lead",
        reviewer_group: str = "security",
        reason: Optional[str] = None,
        repo_path: Optional[str] = None,
        *,
        now: Optional[datetime] = None,
    ) -> bool:
        """Record human approval or rejection decision with single-place transition audit."""
        ref_now = now or datetime.now(UTC)
        decision_reason = reason or (
            "Approved by human reviewer" if approved else "Rejected by human reviewer"
        )
        store = self._supabase()
        if store:
            try:
                result = store.record_decision(
                    plan_id=plan_id,
                    approved=approved,
                    reviewer=reviewer,
                    reviewer_group=reviewer_group,
                    reason=decision_reason,
                    repo_path=repo_path,
                )
                self._remote_results[plan_id] = result
                aggregate_approved = result.get("status") == "approved"
                new_status = str(result.get("status") or ("approved" if approved else "rejected"))
                _emit_transition_audit(
                    event_type="APPROVAL_GRANTED" if approved else "APPROVAL_REJECTED",
                    actor=reviewer,
                    approval_id=result.get("approval_request_id"),
                    plan_id=plan_id,
                    plan_key=result.get("plan_key"),
                    fingerprint=result.get("plan_fingerprint"),
                    pr_number=result.get("applied_pr_number"),
                    old_status="pending",
                    new_status=new_status,
                    extra={
                        "approved": approved,
                        "reviewer_group": reviewer_group,
                        "aggregate_status": result.get("status"),
                        "reason": decision_reason,
                    },
                )
                default_event_bus.publish(
                    "approval_changed",
                    entity_type="approval",
                    entity_id=plan_id,
                    status=new_status,
                    repo=repo_path,
                )
                return aggregate_approved
            except Exception as exc:
                log_or_raise(store, "approval decision", exc)

        with self._lock:
            self._load_persisted(repo_path)
            if plan_id in self._pending_plans:
                del self._pending_plans[plan_id]

            decision = {
                "approved": approved,
                "reviewer": reviewer,
                "reason": decision_reason,
                "reviewer_group": reviewer_group,
                "timestamp": ref_now.timestamp(),
                "status": "approved" if approved else "rejected",
            }
            self._decisions[plan_id] = decision

            target_reqs: List[Dict[str, Any]] = []
            if plan_id.lower() in ("all", "*"):
                target_reqs = [
                    r for r in self._requests.values() if r.get("status") == "pending"
                ]
            else:
                req = self._find_request_for_plan(plan_id)
                if req is not None:
                    target_reqs = [req]

            if not target_reqs:
                self._save_persisted(repo_path)
                _emit_transition_audit(
                    event_type="APPROVAL_GRANTED" if approved else "APPROVAL_REJECTED",
                    actor=reviewer,
                    approval_id=None,
                    plan_id=plan_id,
                    plan_key=None,
                    fingerprint=None,
                    pr_number=None,
                    old_status="pending",
                    new_status="approved" if approved else "rejected",
                    extra={"approved": approved, "reason": decision_reason},
                )
                return approved

            for req in target_reqs:
                old_status = str(req.get("status") or "pending")
                new_status = "approved" if approved else "rejected"
                req["status"] = new_status
                req["decision"] = decision
                req["decided_at"] = ref_now.isoformat()
                req["updated_at"] = ref_now.isoformat()
                for linked_pid in req.get("linked_plan_ids") or []:
                    self._decisions[linked_pid] = dict(decision)
                _emit_transition_audit(
                    event_type="APPROVAL_GRANTED" if approved else "APPROVAL_REJECTED",
                    actor=reviewer,
                    approval_id=req.get("approval_request_id"),
                    plan_id=req.get("plan_id") or plan_id,
                    plan_key=req.get("plan_key"),
                    fingerprint=req.get("plan_fingerprint"),
                    pr_number=_extract_pr_number(
                        req.get("applied_pr_number"), req.get("applied_pr_url")
                    ),
                    old_status=old_status,
                    new_status=new_status,
                    extra={
                        "approved": approved,
                        "reviewer_group": reviewer_group,
                        "reason": decision_reason,
                    },
                )

            self._save_persisted(repo_path)
            default_event_bus.publish(
                "approval_changed",
                entity_type="approval",
                entity_id=plan_id,
                status="approved" if approved else "rejected",
                repo=repo_path,
            )
            logger.info(
                "Recorded human decision for %s: approved=%s by %s",
                plan_id,
                approved,
                reviewer,
            )
            return approved

    def is_approved(self, plan_id: str, repo_path: Optional[str] = None) -> bool:
        """Check whether a plan currently holds an active (unexpired, unconsumed) approval."""
        remote = self._remote_results.get(plan_id)
        if remote:
            return remote.get("status") == "approved"
        store = self._supabase()
        if store:
            try:
                remote = store.get_plan_approval(plan_id, repo_path)
                if remote:
                    self._remote_results[plan_id] = remote
                    return remote.get("status") == "approved"
            except Exception as exc:
                log_or_raise(store, "approval lookup", exc)
        with self._lock:
            self._load_persisted(repo_path)
            req = self._find_request_for_plan(plan_id)
            if req is not None:
                if req.get("status") != "approved":
                    return False
                exp_dt = _parse_iso_dt(req.get("expires_at"))
                if exp_dt is not None and exp_dt <= datetime.now(UTC):
                    return False
                return True
            if (
                self._decisions.get("all", {}).get("approved", False)
                or self._decisions.get("*", {}).get("approved", False)
            ):
                return True
            dec = self._decisions.get(plan_id, {})
            if dec.get("status") in _NON_REUSABLE_STATUSES:
                return False
            return bool(dec.get("approved", False))

    def is_rejected(self, plan_id: str, repo_path: Optional[str] = None) -> bool:
        """Check whether a plan was explicitly rejected and still within cooldown."""
        remote = self._remote_results.get(plan_id)
        if remote:
            return remote.get("status") == "rejected"
        store = self._supabase()
        if store:
            try:
                remote = store.get_plan_approval(plan_id, repo_path)
                if remote:
                    self._remote_results[plan_id] = remote
                    return remote.get("status") == "rejected"
            except Exception as exc:
                log_or_raise(store, "approval lookup", exc)
        with self._lock:
            self._load_persisted(repo_path)
            req = self._find_request_for_plan(plan_id)
            if req is not None:
                return req.get("status") == "rejected"
            if plan_id in self._decisions:
                dec = self._decisions[plan_id]
                if dec.get("status") in _NON_REUSABLE_STATUSES:
                    return False
                return not dec.get("approved", False)
            return False

    def get_decision(self, plan_id: str, repo_path: Optional[str] = None) -> Dict[str, Any]:
        """Return the decision record for a plan."""
        remote = self._remote_results.get(plan_id)
        if remote:
            decision = remote.get("decision")
            return decision if isinstance(decision, dict) else remote
        store = self._supabase()
        if store:
            try:
                remote = store.get_plan_approval(plan_id, repo_path)
                if remote:
                    self._remote_results[plan_id] = remote
                    decision = remote.get("decision")
                    return decision if isinstance(decision, dict) else remote
            except Exception as exc:
                log_or_raise(store, "approval lookup", exc)
        with self._lock:
            self._load_persisted(repo_path)
            req = self._find_request_for_plan(plan_id)
            if req and isinstance(req.get("decision"), dict):
                return dict(req["decision"])
            return self._decisions.get(plan_id, {})

    def list_pending(self) -> List[str]:
        """Return list of plan IDs awaiting human decision."""
        return list(self._pending_plans.keys())

    def list_pending_records(self, repo_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return durable pending requests when Supabase is configured."""
        store = self._supabase()
        if not store:
            return []
        try:
            return store.list_pending(repo_path)
        except Exception as exc:
            log_or_raise(store, "pending approval list", exc)
            return []

    def get_resolution(self, plan_id: str) -> Dict[str, Any]:
        """Return the latest aggregate result cached for an approval operation."""
        return self._remote_results.get(plan_id, {})

    def list_syncable_requests(self, repo_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return pending and approved approval records for GitHub/TTL sync."""
        store = self._supabase()
        if store:
            try:
                return store.list_syncable_approvals(repo_path)
            except Exception as exc:
                log_or_raise(store, "syncable approval list", exc)
        with self._lock:
            self._load_persisted(repo_path)
            return [
                dict(req)
                for req in self._requests.values()
                if req.get("status") in ("pending", "approved")
            ]

    def sync_approvals_with_github(
        self,
        repo_path: str = ".",
        *,
        repo_slug: Optional[str] = None,
        now: Optional[datetime] = None,
        run_id: str = "reconcile_sync",
        state: Optional[VulnFlowState] = None,
    ) -> Dict[str, Any]:
        """Synchronize approval states with GitHub PR status and TTL expiration (no scan/patch/push)."""
        ref_now = now or datetime.now(UTC)
        summary: Dict[str, Any] = {
            "checked": 0,
            "consumed": 0,
            "voided": 0,
            "expired": 0,
            "open": 0,
            "errors": 0,
            "transitions": [],
        }

        records = self.list_syncable_requests(repo_path=repo_path)
        for rec in records:
            approval_id = str(rec.get("approval_request_id") or "")
            status = str(rec.get("status") or "")
            if not approval_id or status not in ("pending", "approved"):
                continue

            summary["checked"] += 1
            exp_dt = _parse_iso_dt(rec.get("expires_at"))
            if exp_dt is not None and exp_dt <= ref_now:
                tr = self.transition_status(
                    approval_id=approval_id,
                    expected_old_status=status,
                    new_status="expired",
                    actor="reconcile_sync",
                    plan_id=rec.get("plan_id"),
                    reason="Approval TTL expired",
                    repo_path=repo_path,
                    run_id=run_id,
                    state=state,
                    now=ref_now,
                )
                if tr.get("transitioned"):
                    summary["expired"] += 1
                    summary["transitions"].append(tr)
                continue

            if status != "approved":
                continue

            pr_num = _extract_pr_number(
                rec.get("applied_pr_number"), rec.get("applied_pr_url")
            )
            if pr_num is None:
                continue

            pr_res = git_server.pr_get(
                pr_number=pr_num,
                repo_dir=repo_path,
                repo_slug=repo_slug,
            )
            if pr_res.get("status") == "error":
                summary["errors"] += 1
                continue
            pr = pr_res.get("pr")
            if not isinstance(pr, dict):
                continue

            is_merged = bool(pr.get("merged") or pr.get("merged_at"))
            pr_state = str(pr.get("state") or "").lower()

            if is_merged:
                merged_sha = pr.get("merge_commit_sha") or pr.get("head_sha")
                tr = self.transition_status(
                    approval_id=approval_id,
                    expected_old_status="approved",
                    new_status="consumed",
                    actor="reconcile_sync",
                    plan_id=rec.get("plan_id"),
                    merged_sha=merged_sha,
                    reason="Applied PR merged on GitHub",
                    repo_path=repo_path,
                    run_id=run_id,
                    state=state,
                    now=ref_now,
                )
                if tr.get("transitioned"):
                    summary["consumed"] += 1
                    summary["transitions"].append(tr)
                    self._sync_state_plan_lifecycle(
                        state,
                        rec.get("plan_id"),
                        rec.get("plan_key"),
                        PlanLifecycleStatus.MERGED,
                        pr_number=pr_num,
                        reason="Applied PR merged on GitHub",
                    )
            elif pr_state == "closed":
                tr = self.transition_status(
                    approval_id=approval_id,
                    expected_old_status="approved",
                    new_status="void",
                    actor="reconcile_sync",
                    plan_id=rec.get("plan_id"),
                    void_reason="pr_closed_unmerged",
                    reason="Applied PR closed without merge",
                    repo_path=repo_path,
                    run_id=run_id,
                    state=state,
                    now=ref_now,
                )
                if tr.get("transitioned"):
                    summary["voided"] += 1
                    summary["transitions"].append(tr)
                    self._sync_state_plan_lifecycle(
                        state,
                        rec.get("plan_id"),
                        rec.get("plan_key"),
                        PlanLifecycleStatus.CLOSED_REJECTED,
                        pr_number=pr_num,
                        reason="Applied PR closed without merge",
                    )
            elif pr_state == "open":
                summary["open"] += 1

        return summary

    @staticmethod
    def _sync_state_plan_lifecycle(
        state: Optional[VulnFlowState],
        plan_id: Optional[str],
        plan_key: Optional[str],
        lifecycle: PlanLifecycleStatus,
        *,
        pr_number: Optional[int],
        reason: str,
    ) -> None:
        if state is None:
            return
        for plan in state.plans:
            if (plan_id and plan.id == plan_id) or (
                plan_key and getattr(plan, "plan_key", None) == plan_key
            ):
                transition_plan_lifecycle(
                    state,
                    plan,
                    lifecycle,
                    actor="reconcile_sync",
                    pr_number=pr_number,
                    reason=reason,
                )


# Global approval gate instance
global_approval_gate = ApprovalGate()


def sync_approvals_with_github(
    repo_path: str = ".",
    *,
    repo_slug: Optional[str] = None,
    now: Optional[datetime] = None,
    run_id: str = "reconcile_sync",
    state: Optional[VulnFlowState] = None,
) -> Dict[str, Any]:
    """Read GitHub PR status and update approval/lifecycle records through the single gate."""
    return global_approval_gate.sync_approvals_with_github(
        repo_path=repo_path,
        repo_slug=repo_slug,
        now=now,
        run_id=run_id,
        state=state,
    )


def save_run_state(state: VulnFlowState, repo_path: Optional[str] = None) -> Path:
    """Persist run state when execution pauses for human approval."""
    store = SupabaseStore.from_env()
    supabase_saved = False
    if store:
        try:
            store.save_checkpoint(state)
            supabase_saved = True
        except Exception as exc:
            log_or_raise(store, "checkpoint save", exc)

    if supabase_saved:
        logger.info("Paused run state saved to Supabase checkpoint for %s", state.run_id)
        return Path(f".vulnflow/state_{state.run_id}.json")

    try:
        base_dir = Path(repo_path) if repo_path else Path(".")
        target_dir = base_dir / ".vulnflow"
        target_dir.mkdir(parents=True, exist_ok=True)
        state_file = target_dir / f"state_{state.run_id}.json"
        latest_file = target_dir / "pending_state.json"

        data = state.to_dict()
        with open(state_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        with open(latest_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

        logger.info("Paused run state saved to %s", state_file)
        return state_file
    except Exception as exc:
        if supabase_saved:
            logger.warning(
                "Could not save local checkpoint file to %s (%s), but Supabase persistence succeeded.",
                repo_path,
                exc,
            )
            fallback_dir = Path("/tmp/.vulnflow")
            try:
                fallback_dir.mkdir(parents=True, exist_ok=True)
                fallback_file = fallback_dir / f"state_{state.run_id}.json"
                with open(fallback_file, "w", encoding="utf-8") as f:
                    json.dump(state.to_dict(), f, indent=2)
                return fallback_file
            except Exception:
                return Path(f".vulnflow/state_{state.run_id}.json")
        raise


def load_run_state(repo_path: Optional[str] = None, run_id: Optional[str] = None) -> Optional[VulnFlowState]:
    """Load paused run state from disk to resume execution."""
    store = SupabaseStore.from_env()
    if store:
        try:
            remote_state = store.load_checkpoint(repo_path, run_id)
            if remote_state:
                return VulnFlowState.from_dict(remote_state)
        except Exception as exc:
            log_or_raise(store, "checkpoint load", exc)

    base_dir = Path(repo_path) if repo_path else Path(".")
    target_dir = base_dir / ".vulnflow"

    if run_id:
        target_f = target_dir / f"state_{run_id}.json"
    else:
        target_f = target_dir / "pending_state.json"

    if not target_f.exists():
        return None

    try:
        with open(target_f, "r", encoding="utf-8") as f:
            data = json.load(f)
            return VulnFlowState.from_dict(data)
    except Exception as exc:
        logger.warning("Could not load run state from %s: %s", target_f, exc)
        return None
