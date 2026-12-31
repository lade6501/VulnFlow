"""
api/routes/approvals.py
API endpoints for listing and submitting human approval or rejection of plans.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import quote

from api.routes.auth import auth_login_url
from api.routes.html_views import (
    render_action_page,
    render_approval_confirmation_page,
    render_approval_result_page,
    render_sso_otp_gate_page,
    render_sso_redirect_gate_page,
    render_status_paragraph,
)
from api.security import ApiSecurityError, validate_repo_path
from vulnflow.contracts.approval import (
    ApprovalDecisionHistoryItem,
    ApprovalDecisionResponse,
    ApprovalStatus,
    PendingApprovalDetailResponse,
    PendingApprovalListResponse,
    PendingApprovalResponse,
    PendingApprovalSummaryItem,
    PendingApprovalSummaryListResponse,
)
from vulnflow.contracts.finding import Finding
from vulnflow.contracts.remediation_plan import RemediationAction, RemediationPlan
from vulnflow.core.approval_tokens import (
    ApprovalTokenError,
    is_remote_repo_slug,
    is_token_consumed,
    mark_token_consumed,
    verify_email_action_token,
)
from vulnflow.core.coupling import coupled_cluster_details
from vulnflow.core.sast_catalog import (
    describe_sast_rule,
    extract_sast_file_location,
    infer_ecosystem_from_path,
)
from vulnflow.core.sso_auth import (
    AuthenticatedUser,
    SSOConfig,
    authorize_approver,
    resolve_authenticated_user,
)
from vulnflow.mcp_servers.external import github_mcp_bridge
from vulnflow.observability.audit_log import audit_logger
from vulnflow.orchestrator.approval import global_approval_gate, load_run_state
from vulnflow.orchestrator.graph import run_workflow
from vulnflow.reporting.markdown import write_markdown_report
from vulnflow.store.run_store import default_run_store
from vulnflow.store.supabase_store import (
    SupabaseStore,
    SupabaseStoreError,
    configured_approver_groups,
)

logger = logging.getLogger("vulnflow.api.approvals")


def _infer_approval_ecosystem(
    target_package: Any = None,
    root_cause_id: Any = None,
    fallback_ecosystem: Any = None,
    *,
    file_path: Optional[str] = None,
) -> str:
    """Normalize an approval item's package ecosystem for UI filtering."""
    path_eco = infer_ecosystem_from_path(
        file_path or extract_sast_file_location(root_cause_id=str(root_cause_id or ""))
    )
    if path_eco:
        return path_eco
    for candidate in (target_package or "", root_cause_id or ""):
        text = str(candidate).strip().lower()
        if not text:
            continue
        if text.startswith(("npm:", "node:")):
            return "npm"
        if text.startswith(("pip:", "pypi:", "python:")):
            return "python"
        if text.startswith(("maven:", "gradle:", "java:")):
            return "java"
        if text.startswith(("go:", "golang:")):
            return "go"
        if text.startswith(("cargo:", "rust:")):
            return "cargo"
        if text.startswith(("gem:", "rubygems:", "bundler:", "ruby:")):
            return "ruby"
        if text.startswith(("nuget:", "dotnet:")):
            return "nuget"
        if text.startswith("secret:"):
            return "secrets"
    norm = str(fallback_ecosystem or "").strip().lower()
    if norm in {"pip", "pypi", "python"}:
        return "python"
    if norm in {"npm", "node"}:
        return "npm"
    if norm in {"maven", "gradle", "java"}:
        return "java"
    if norm in {"go", "golang"}:
        return "go"
    if norm in {"cargo", "rust"}:
        return "cargo"
    if norm in {"gem", "rubygems", "bundler", "ruby"}:
        return "ruby"
    if norm in {"nuget", "dotnet"}:
        return "nuget"
    return norm or "other"


def _format_sast_display(
    *,
    target_package: str,
    action: str,
    current_version: str,
    proposed_version: str,
    root_cause_id: Optional[str] = None,
    rationale: Optional[str] = None,
    reason: Optional[str] = None,
    evidence: Optional[list[dict[str, Any]]] = None,
    findings: Optional[list[dict[str, Any]]] = None,
) -> tuple[Optional[str], Optional[str], str, str, str]:
    """Return human-readable (display_title, file_path, current_ver, proposed_ver, rationale) for SAST plans."""
    is_sast = action.upper() == "CODE_FIX" or target_package.lower().startswith("sast:")
    if not is_sast:
        return None, None, current_version, proposed_version, rationale or ""

    info = describe_sast_rule(target_package)
    loc_evidence = list(evidence or [])
    for finding in findings or []:
        if isinstance(finding, dict) and isinstance(finding.get("location"), dict):
            loc_evidence.append(finding["location"])
    loc = extract_sast_file_location(
        root_cause_id=root_cause_id,
        rationale=rationale,
        reason=reason,
        evidence=loc_evidence,
    )
    eff_current = loc if (loc and current_version in {"", "unknown", "0.0.0", "source"}) else current_version
    eff_proposed = "code patch" if proposed_version in {"", "N/A"} else proposed_version
    eff_rationale = rationale or ""
    if not eff_rationale or eff_rationale.startswith("Remediate static analysis finding"):
        cwe_note = f" ({info['cwe']})" if info["cwe"] else ""
        loc_note = f" at {loc}" if loc else ""
        eff_rationale = f"{info['title']}{cwe_note}{loc_note} — {info['description']}"
    return info["title"], loc, eff_current, eff_proposed, eff_rationale


def _created_at_sort_key(value: Any) -> float:
    """Parse ISO or epoch created_at timestamps for newest-first queue ordering."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value) / 1000.0 if value > 10_000_000_000 else float(value)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed.timestamp()
        except ValueError:
            return 0.0
    return 0.0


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


def _annotate_coupled_approvals(
    pending: Sequence[PendingApprovalResponse | PendingApprovalSummaryItem],
) -> None:
    """Populate coupled_plan_ids, coupled_packages, shared_dependencies, and coupled_reason."""
    if len(pending) <= 1:
        return

    by_repo: dict[str, list[PendingApprovalResponse | PendingApprovalSummaryItem]] = {}
    for item in pending:
        by_repo.setdefault(item.repo, []).append(item)

    runs_cache: list[dict[str, Any]] | None = None

    def _absorb_snapshot(
        snap: dict[str, Any],
        state_findings: list[Finding],
        seen_finding_ids: set[str],
        plan_finding_ids: dict[str, list[str]],
        audit_bundles: list[tuple[list[str], list[str]]],
    ) -> None:
        for raw_f in snap.get("deduped_findings") or snap.get("findings") or []:
            if not isinstance(raw_f, dict):
                continue
            try:
                f_obj = Finding.from_dict(raw_f)
            except Exception:
                continue
            if f_obj.id not in seen_finding_ids:
                seen_finding_ids.add(f_obj.id)
                state_findings.append(f_obj)
        for p_key in ("pending_approval_plans", "plans"):
            for raw_p in snap.get(p_key) or []:
                if isinstance(raw_p, dict) and raw_p.get("id"):
                    pid = str(raw_p["id"])
                    if pid not in plan_finding_ids:
                        plan_finding_ids[pid] = [
                            str(fid) for fid in (raw_p.get("finding_ids") or [])
                        ]
        for ev in snap.get("audit_events") or []:
            if (
                isinstance(ev, dict)
                and ev.get("event_type") == "COUPLED_APPROVAL_BUNDLE_DETECTED"
                and isinstance(ev.get("payload"), dict)
            ):
                p = ev["payload"]
                b_ids = [str(x) for x in (p.get("plan_ids") or []) if x]
                b_shared = [str(x) for x in (p.get("shared_dependencies") or []) if x]
                if len(b_ids) > 1:
                    audit_bundles.append((b_ids, b_shared))

    for repo, items in by_repo.items():
        if len(items) <= 1:
            continue

        repo_dir: Path | str = ""
        if not is_remote_repo_slug(repo):
            cand = Path(repo)
            if cand.is_dir():
                repo_dir = cand

        state_findings: list[Finding] = []
        seen_finding_ids: set[str] = set()
        plan_finding_ids: dict[str, list[str]] = {}
        audit_bundles: list[tuple[list[str], list[str]]] = []

        if isinstance(repo_dir, Path):
            p_state_f = repo_dir / ".vulnflow" / "pending_state.json"
            if p_state_f.is_file():
                try:
                    st_data = json.loads(p_state_f.read_text(encoding="utf-8"))
                    if isinstance(st_data, dict):
                        _absorb_snapshot(
                            st_data,
                            state_findings,
                            seen_finding_ids,
                            plan_finding_ids,
                            audit_bundles,
                        )
                except (OSError, json.JSONDecodeError, TypeError):
                    pass

        run_ids = list(
            dict.fromkeys(
                str(getattr(item, "run_id", "") or "").strip()
                for item in items
                if getattr(item, "run_id", None)
            )
        )
        if run_ids:
            for rid in run_ids[:3]:
                try:
                    run_rec = default_run_store.get_run(rid)
                except Exception:
                    run_rec = None
                if isinstance(run_rec, dict) and isinstance(run_rec.get("evidence_snapshot"), dict):
                    _absorb_snapshot(
                        run_rec["evidence_snapshot"],
                        state_findings,
                        seen_finding_ids,
                        plan_finding_ids,
                        audit_bundles,
                    )
                    # Newest run with recorded bundles/findings already captures the latest lockfile graph.
                    if audit_bundles or state_findings:
                        break
        elif not state_findings and not audit_bundles:
            if runs_cache is None:
                try:
                    runs_cache = default_run_store.list_runs(limit=15, include_evidence=True)
                except Exception:
                    runs_cache = []
            for run_rec in runs_cache:
                run_repo = str(run_rec.get("repo_path") or "")
                if not run_repo:
                    continue
                if run_repo == repo or run_repo.rstrip("/").split("/")[-1] == repo.rstrip("/").split("/")[-1]:
                    snap = run_rec.get("evidence_snapshot")
                    if isinstance(snap, dict):
                        _absorb_snapshot(
                            snap,
                            state_findings,
                            seen_finding_ids,
                            plan_finding_ids,
                            audit_bundles,
                        )
                        if state_findings or audit_bundles:
                            break

        synth_plans: list[RemediationPlan] = []
        item_by_id: dict[str, PendingApprovalResponse | PendingApprovalSummaryItem] = {}
        for item in items:
            raw_act = (item.action or "BUMP").lower()
            try:
                action = RemediationAction(raw_act)
            except ValueError:
                continue
            item_by_id[item.id] = item
            synth_plans.append(
                RemediationPlan(
                    id=item.id,
                    root_cause_id=f"PKG-{item.target_package}",
                    finding_ids=plan_finding_ids.get(item.id, []),
                    action=action,
                    target_package=item.target_package,
                    target_version=item.proposed_version,
                    rationale=getattr(item, "rationale", "") or getattr(item, "reason", ""),
                )
            )

        # Collect candidate clusters from recorded CI bundles and finding overlap, then merge
        # overlapping plan IDs via Union-Find so every pending plan belongs to at most one bundle.
        raw_clusters: list[tuple[list[str], set[str]]] = []
        for b_ids, b_shared in audit_bundles:
            present = [pid for pid in dict.fromkeys(b_ids) if pid in item_by_id]
            if len(present) > 1:
                raw_clusters.append((present, set(b_shared)))

        for detail in coupled_cluster_details(synth_plans, state_findings, repo_dir):
            cluster_ids = [p.id for p in detail["plans"]]
            if len(cluster_ids) > 1:
                raw_clusters.append(
                    (cluster_ids, {str(s) for s in (detail.get("shared_dependencies") or [])})
                )

        parent_by_pid: dict[str, str] = {}

        def _uf_find(x: str) -> str:
            parent_by_pid.setdefault(x, x)
            while parent_by_pid[x] != x:
                parent_by_pid[x] = parent_by_pid[parent_by_pid[x]]
                x = parent_by_pid[x]
            return x

        def _uf_union(a: str, b: str) -> None:
            ra, rb = _uf_find(a), _uf_find(b)
            if ra != rb:
                parent_by_pid[rb] = ra

        for c_ids, _ in raw_clusters:
            first = c_ids[0]
            _uf_find(first)
            for nxt in c_ids[1:]:
                _uf_union(first, nxt)

        merged_ids: dict[str, list[str]] = {}
        merged_shared: dict[str, set[str]] = {}
        for c_ids, c_shared in raw_clusters:
            root = _uf_find(c_ids[0])
            bucket = merged_ids.setdefault(root, [])
            for pid in c_ids:
                if pid not in bucket:
                    bucket.append(pid)
            merged_shared.setdefault(root, set()).update(c_shared)

        for root, cluster_ids in merged_ids.items():
            if len(cluster_ids) <= 1:
                continue
            shared = sorted(merged_shared.get(root, set()))
            shared_preview = ", ".join(shared[:6]) + (
                f" (+{len(shared) - 6} more)" if len(shared) > 6 else ""
            )
            for pid in cluster_ids:
                target_item = item_by_id.get(pid)
                if not target_item:
                    continue
                peer_ids = [oid for oid in cluster_ids if oid != pid]
                peer_pkgs = [
                    item_by_id[oid].target_package for oid in peer_ids if oid in item_by_id
                ]
                peer_preview = ", ".join(peer_pkgs[:4]) + (
                    f" (+{len(peer_pkgs) - 4} more)" if len(peer_pkgs) > 4 else ""
                )
                target_item.coupled_plan_ids = peer_ids
                target_item.coupled_packages = peer_pkgs
                target_item.shared_dependencies = shared
                if shared_preview:
                    target_item.coupled_reason = (
                        f"Coupled with {peer_preview} via shared transitive/lockfile dependencies "
                        f"({shared_preview}). Approve all coupled plans together so shared pins "
                        "resolve atomically and post-fix verification passes."
                    )
                else:
                    target_item.coupled_reason = (
                        f"Coupled with {peer_preview} via shared transitive or lockfile dependency edges. "
                        "Approve all coupled plans together so shared pins resolve atomically and "
                        "post-fix verification passes."
                    )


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
            target_pkg = plan.get("target_package") or plan.get("root_cause_id") or "unknown"
            act_str = str(plan.get("action") or "unknown").upper()
            disp_title, sast_loc, eff_cur, eff_prop, eff_rat = _format_sast_display(
                target_package=target_pkg,
                action=act_str,
                current_version=current_version,
                proposed_version=plan.get("target_version") or "N/A",
                root_cause_id=plan.get("root_cause_id"),
                rationale=str(plan.get("rationale") or ""),
                reason=str(reason or ""),
                evidence=evidence if isinstance(evidence, list) else None,
                findings=linked_findings,
            )
            pending.append(
                PendingApprovalResponse(
                    id=plan_id,
                    repo=repo,
                    target_package=target_pkg,
                    display_title=disp_title,
                    file_path=sast_loc,
                    current_version=eff_cur,
                    proposed_version=eff_prop,
                    action=act_str,
                    risk_tier=str(plan.get("risk_tier") or "review").upper(),
                    ecosystem=_infer_approval_ecosystem(
                        target_pkg,
                        plan.get("root_cause_id"),
                        snapshot.get("ecosystem"),
                        file_path=sast_loc,
                    ),
                    reason=reason or "Requires human security review.",
                    rationale=eff_rat,
                    diff=patch_diff or evidence_diff,
                    required_groups=configured_approver_groups(),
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
    """Index current_version, diff, and ecosystem by plan_id from persisted run snapshots."""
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
                "ecosystem": _infer_approval_ecosystem(
                    plan.get("target_package"),
                    plan.get("root_cause_id"),
                    snapshot.get("ecosystem"),
                ),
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

        try:
            count_fn = getattr(store, "count_pending_runs", None)
            if callable(count_fn):
                queue.recorded_pending_runs = count_fn(repo_path)
            else:
                raise SupabaseStoreError("count_pending_runs unavailable on store")
        except SupabaseStoreError:
            runs = default_run_store.list_runs(limit=20)
            if repo_path:
                runs = [
                    run for run in runs
                    if isinstance(run.get("repo_path"), str) and _same_repo(run["repo_path"], repo_path)
                ]
            queue.recorded_pending_runs = sum(
                1 for run in runs if run.get("terminal_status") == "pending_approval"
            )

        for record in records:
            plan_id = record.get("plan_id")
            repo = record.get("repository_key") or repo_path or "workspace"
            key = (repo, str(plan_id))
            if not plan_id or key in seen_ids:
                continue
            seen_ids.add(key)
            target_pkg = (
                record.get("target_package")
                or record.get("root_cause_id")
                or "unknown"
            )
            act_str = str(record.get("action", "BUMP")).upper()
            disp_title, sast_loc, eff_cur, eff_prop, eff_rat = _format_sast_display(
                target_package=target_pkg,
                action=act_str,
                current_version=record.get("current_version") or "unknown",
                proposed_version=record.get("target_version") or "N/A",
                root_cause_id=record.get("root_cause_id"),
                rationale=record.get("rationale") or "",
                reason=record.get("policy_reason") or "",
            )
            pending.append(
                PendingApprovalResponse(
                    id=str(plan_id),
                    approval_request_id=record.get("approval_request_id"),
                    repo=repo,
                    target_package=target_pkg,
                    display_title=disp_title,
                    file_path=sast_loc,
                    current_version=eff_cur,
                    proposed_version=eff_prop,
                    action=act_str,
                    risk_tier=str(record.get("risk_tier", "REVIEW")).upper(),
                    ecosystem=_infer_approval_ecosystem(
                        target_pkg,
                        record.get("root_cause_id"),
                        record.get("ecosystem"),
                        file_path=sast_loc,
                    ),
                    reason=record.get("policy_reason") or "Requires human security review.",
                    rationale=eff_rat,
                    diff=record.get("diff") or "",
                    required_groups=record.get("required_groups") or configured_approver_groups(),
                    satisfied_groups=record.get("satisfied_groups") or [],
                    created_at=record.get("created_at"),
                )
            )
        pending.sort(key=lambda item: _created_at_sort_key(item.created_at), reverse=True)
        _annotate_coupled_approvals(pending)
        queue.plans = pending
        return queue

    # Offline / test fallback when Supabase is not configured
    try:
        runs = default_run_store.list_runs(limit=500, include_evidence=True)
    except TypeError:
        runs = default_run_store.list_runs(limit=500)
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
                        target_pkg = (
                            p_dict.get("target_package")
                            or p_dict.get("root_cause_id")
                            or "unknown"
                        )
                        pending.append(
                            PendingApprovalResponse(
                                id=p_id,
                                repo=target_repo,
                                target_package=target_pkg,
                                current_version=p_dict.get("installed_version")
                                or installed_version,
                                proposed_version=p_dict.get("target_version")
                                or "N/A",
                                action=str(p_dict.get("action", "UNKNOWN")).upper(),
                                risk_tier=str(
                                    p_dict.get("risk_tier", "REVIEW")
                                ).upper(),
                                ecosystem=_infer_approval_ecosystem(
                                    target_pkg,
                                    p_dict.get("root_cause_id"),
                                    st_data.get("ecosystem"),
                                ),
                                reason=policy_reason
                                or "Requires human security review.",
                                rationale=p_dict.get("rationale") or "",
                                diff=diff_snippet,
                                created_at=_created_at_iso(p_state_f.stat().st_mtime),
                            )
                        )
            except (OSError, ApiSecurityError, json.JSONDecodeError, TypeError, AttributeError) as exc:
                logger.debug("Could not read pending state file %s: %s", p_state_f, exc)

    pending.sort(key=lambda item: _created_at_sort_key(item.created_at), reverse=True)
    _annotate_coupled_approvals(pending)
    queue.plans = pending
    return queue


def list_pending_approvals(repo_path: str | None = None) -> list[PendingApprovalResponse]:
    return get_approval_queue(repo_path).plans


def get_approval_summary(
    repo_path: str | None = None,
) -> PendingApprovalSummaryListResponse:
    """Return lightweight pending approval summaries (<1 KB under normal conditions)."""
    store = SupabaseStore.from_env()
    if store is not None:
        response = PendingApprovalSummaryListResponse(
            organization_slug=store.config.organization_slug
        )
        try:
            records = store.list_pending_summaries(repo_path)
            response.supabase_status = "checked"
        except SupabaseStoreError:
            logger.warning("Could not read Supabase pending approval summaries")
            response.supabase_status = "unavailable"
            records = []

        try:
            response.recorded_pending_runs = store.count_pending_runs(repo_path)
        except SupabaseStoreError:
            response.recorded_pending_runs = 0

        items: list[PendingApprovalSummaryItem] = []
        seen: set[tuple[str, str]] = set()
        for record in records:
            plan_id = record.get("plan_id")
            repo = record.get("repository_key") or repo_path or "workspace"
            key = (repo, str(plan_id))
            if not plan_id or key in seen:
                continue
            seen.add(key)
            target_pkg = (
                record.get("target_package")
                or record.get("root_cause_id")
                or "unknown"
            )
            act_str = str(record.get("action") or "BUMP").upper()
            disp_title, sast_loc, eff_cur, eff_prop, _eff_rat = _format_sast_display(
                target_package=target_pkg,
                action=act_str,
                current_version=record.get("current_version") or "unknown",
                proposed_version=record.get("target_version") or "N/A",
                root_cause_id=record.get("root_cause_id"),
                rationale=record.get("rationale") or "",
                reason=record.get("policy_reason") or "",
            )
            items.append(
                PendingApprovalSummaryItem(
                    id=str(plan_id),
                    approval_request_id=record.get("approval_request_id"),
                    repo=repo,
                    run_id=record.get("run_id"),
                    target_package=target_pkg,
                    display_title=disp_title,
                    file_path=sast_loc,
                    current_version=eff_cur,
                    proposed_version=eff_prop,
                    action=act_str,
                    risk_tier=str(record.get("risk_tier") or "REVIEW").upper(),
                    ecosystem=_infer_approval_ecosystem(
                        target_pkg,
                        record.get("root_cause_id"),
                        record.get("ecosystem"),
                        file_path=sast_loc,
                    ),
                    required_groups=record.get("required_groups") or configured_approver_groups(),
                    satisfied_groups=record.get("satisfied_groups") or [],
                    created_at=record.get("created_at"),
                )
            )
        items.sort(key=lambda item: _created_at_sort_key(item.created_at), reverse=True)
        _annotate_coupled_approvals(items)
        response.plans = items
        response.count = len(items)
        return response

    full_queue = get_approval_queue(repo_path=repo_path)
    summary_items = [
        PendingApprovalSummaryItem(
            id=plan.id,
            approval_request_id=plan.approval_request_id,
            repo=plan.repo,
            target_package=plan.target_package,
            display_title=plan.display_title,
            file_path=plan.file_path,
            current_version=plan.current_version,
            proposed_version=plan.proposed_version,
            action=plan.action,
            risk_tier=plan.risk_tier,
            ecosystem=plan.ecosystem,
            required_groups=plan.required_groups,
            satisfied_groups=plan.satisfied_groups,
            coupled_plan_ids=plan.coupled_plan_ids,
            coupled_packages=plan.coupled_packages,
            shared_dependencies=plan.shared_dependencies,
            coupled_reason=plan.coupled_reason,
            created_at=plan.created_at,
        )
        for plan in full_queue.plans
    ]
    return PendingApprovalSummaryListResponse(
        plans=summary_items,
        count=len(summary_items),
        supabase_status=full_queue.supabase_status,
        organization_slug=full_queue.organization_slug,
        recorded_pending_runs=full_queue.recorded_pending_runs,
    )


def get_approval_detail(
    plan_id: str,
    repo_path: str | None = None,
) -> PendingApprovalDetailResponse | None:
    """Fetch full details (reason, rationale, diff, decisions) for a single approval plan."""
    store = SupabaseStore.from_env()
    if store is not None:
        try:
            detail = store.get_approval_detail(plan_id, repo_path=repo_path)
            if detail:
                target_pkg = str(detail.get("targetPackage") or "unknown")
                act_str = str(detail.get("action") or "BUMP").upper()
                disp_title, sast_loc, eff_cur, eff_prop, eff_rat = _format_sast_display(
                    target_package=target_pkg,
                    action=act_str,
                    current_version=str(detail.get("currentVersion") or "unknown"),
                    proposed_version=str(detail.get("proposedVersion") or "N/A"),
                    rationale=str(detail.get("rationale") or ""),
                    reason=str(detail.get("reason") or ""),
                )
                decisions = [
                    ApprovalDecisionHistoryItem(
                        reviewer=str(d.get("reviewer") or ""),
                        reviewer_group=str(d.get("reviewerGroup") or "security"),
                        approved=bool(d.get("approved")),
                        reason=str(d.get("reason") or ""),
                        created_at=d.get("createdAt"),
                    )
                    for d in (detail.get("decisions") or [])
                    if isinstance(d, dict)
                ]
                return PendingApprovalDetailResponse(
                    id=str(detail.get("id") or plan_id),
                    approval_request_id=detail.get("approvalRequestId"),
                    repo=str(detail.get("repo") or repo_path or "workspace"),
                    run_id=detail.get("runId"),
                    target_package=target_pkg,
                    display_title=disp_title,
                    file_path=sast_loc,
                    current_version=eff_cur,
                    proposed_version=eff_prop,
                    action=act_str,
                    risk_tier=str(detail.get("riskTier") or "REVIEW").upper(),
                    ecosystem=_infer_approval_ecosystem(
                        target_pkg,
                        None,
                        detail.get("ecosystem"),
                        file_path=sast_loc,
                    ),
                    reason=str(detail.get("reason") or "Requires human security review."),
                    rationale=eff_rat,
                    diff=str(detail.get("diff") or ""),
                    status=str(detail.get("status") or "pending"),
                    required_groups=detail.get("requiredGroups") or configured_approver_groups(),
                    satisfied_groups=detail.get("satisfiedGroups") or [],
                    decisions=decisions,
                    created_at=detail.get("createdAt"),
                )
        except SupabaseStoreError as exc:
            logger.warning("Could not fetch Supabase approval detail for %s: %s", plan_id, exc)
            return None

    full_queue = get_approval_queue(repo_path=repo_path)
    match = next((p for p in full_queue.plans if p.id == plan_id), None)
    if match is None:
        return None
    return PendingApprovalDetailResponse(
        **match.model_dump(),
        status="pending",
        decisions=[],
    )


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
                logger.info(
                    "Triggered GitHub Actions workflow %s on %s/%s (ref=%s) for plan(s) %s",
                    workflow_id,
                    owner,
                    repo_name,
                    ref,
                    ",".join(plan_ids),
                )
                audit_logger.log(
                    run_id=target_run_id or "approval_system",
                    event_type="CI_WORKFLOW_DISPATCHED",
                    actor="api.approvals",
                    payload={
                        "repo": effective_repo,
                        "plan_ids": plan_ids,
                        "workflow_id": workflow_id,
                        "ref": ref,
                        "workflow_dispatch": workflow_dispatch,
                    },
                )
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
            audit_logger.log(
                run_id=target_run_id or "approval_system",
                event_type="CI_WORKFLOW_DISPATCH_FAILED",
                actor="api.approvals",
                payload={
                    "repo": effective_repo,
                    "plan_ids": plan_ids,
                    "workflow_id": workflow_id,
                    "ref": ref,
                    "workflow_dispatch": workflow_dispatch,
                },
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
        logger.warning(
            "GitHub Actions resume deferred for %s (plan_ids=%s): VULNFLOW_GITHUB_RESUME_WORKFLOW is not set",
            effective_repo,
            ",".join(plan_ids),
        )
        audit_logger.log(
            run_id=target_run_id or "approval_system",
            event_type="CI_WORKFLOW_DISPATCH_FAILED",
            actor="api.approvals",
            payload={
                "repo": effective_repo,
                "plan_ids": plan_ids,
                "reason": "missing_resume_workflow_env",
            },
        )
        return {
            "run_id": target_run_id,
            "terminal_status": "approved_awaiting_ci",
            "prs_opened": 0,
            "resume_mode": "deferred_to_ci",
            "workflow_dispatch": {
                "status": "unconfigured",
                "reason": "missing_resume_workflow_env",
            },
        }

    saved_state = load_run_state(repo_path=effective_repo, run_id=target_run_id)
    if not saved_state:
        logger.warning(
            "Local approval resume skipped: no paused run state found for repo=%s run_id=%s",
            effective_repo,
            target_run_id,
        )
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
    resume_mode: str | None = None
    workflow_dispatch: dict[str, Any] | None = None

    if aggregate_approved and resume:
        resumed = _resume_after_approval(
            effective_repo=effective_repo,
            plan_ids=[plan_id],
        )
        run_id = resumed["run_id"]
        terminal_status = resumed["terminal_status"]
        prs_opened = resumed["prs_opened"]
        resume_mode = resumed.get("resume_mode")
        workflow_dispatch = resumed.get("workflow_dispatch")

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
        resume_mode=resume_mode,
        workflow_dispatch=workflow_dispatch,
    )


def _resolve_effective_repo(repo_path: str) -> str:
    if is_remote_repo_slug(repo_path):
        return repo_path.strip()
    effective_repo = repo_path
    if SupabaseStore.from_env() is None and effective_repo in (".", "workspace"):
        for cand in (Path("../../test-vulnflow-repo"), Path("../test-vulnflow-repo"), Path("test-vulnflow-repo")):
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


def _wrap_action_page(title: str, message: str, *, tone: str = "muted") -> str:
    return render_action_page(title, render_status_paragraph(message, tone=tone))


def _db_approver_checker(repo_path: str) -> Any:
    """Return a DB approver lookup closure when Supabase is configured, else None."""
    store = SupabaseStore.from_env()
    if not store:
        return None

    def _check(email: str, group: str) -> Optional[bool]:
        try:
            return store.check_approver(
                email=email,
                approver_group=group,
                repo_path=repo_path,
            )
        except SupabaseStoreError as exc:
            logger.warning("Could not query Supabase approver directory: %s", exc)
            return None

    return _check


def _is_email_token_used(jti: str, repo_path: str) -> bool:
    if not jti:
        return False
    store = SupabaseStore.from_env()
    if store:
        try:
            if store.is_email_token_consumed(jti):
                return True
        except SupabaseStoreError as exc:
            logger.warning("Could not check Supabase consumed token ledger: %s", exc)
    return is_token_consumed(jti, repo_path=repo_path)


def _consume_email_token_atomically(
    *,
    jti: str,
    exp: int,
    run_id: str,
    repo_path: str,
    consumed_by_email: Optional[str],
) -> bool:
    if not jti:
        return False
    store = SupabaseStore.from_env()
    if store:
        try:
            consumed = store.consume_email_token(
                jti=jti,
                exp=exp,
                run_id=run_id,
                consumed_by_email=consumed_by_email,
            )
            if not consumed:
                return False
            mark_token_consumed(jti, exp, repo_path=repo_path)
            return True
        except SupabaseStoreError as exc:
            logger.warning("Could not consume token in Supabase, using local ledger: %s", exc)
    if is_token_consumed(jti, repo_path=repo_path):
        return False
    mark_token_consumed(jti, exp, repo_path=repo_path)
    return True


def _render_sso_login_gate_html(token: str, cfg: SSOConfig) -> tuple[int, str]:
    """Render an unauthenticated SSO login gate without leaking plan details."""
    if cfg.backend == "unconfigured":
        return 503, _wrap_action_page(
            "SSO Configuration Required",
            "Approval authentication is required, but no SSO/OIDC provider is configured on the server. "
            "Configure Supabase Auth or OIDC settings and retry.",
            tone="error",
        )

    next_path = f"/api/approvals/email-action?token={quote(token, safe='')}"
    if cfg.backend == "supabase" and cfg.supabase_login_method == "otp":
        return 401, render_sso_otp_gate_page(next_path)

    provider_label = (
        f"Sign in with {cfg.supabase_login_method.upper()}"
        if cfg.backend == "supabase" and cfg.supabase_login_method not in {"", "sso"}
        else "Sign in with Enterprise SSO"
    )
    return 401, render_sso_redirect_gate_page(auth_login_url(next_path), provider_label)


def render_email_action_confirmation_html(
    token: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    session_user: Optional[AuthenticatedUser] = None,
) -> tuple[int, str]:
    """Render a Gmail-scanner-safe confirmation form on GET without mutating any state."""
    try:
        claims = verify_email_action_token(token)
        validated_repo, _ = _validate_email_repo_target(str(claims.get("repo_path", ".")))
    except (ApprovalTokenError, ApiSecurityError) as exc:
        return 401 if isinstance(exc, ApprovalTokenError) else 422, _wrap_action_page(
            "Invalid or Expired Approval Link", str(exc), tone="error"
        )

    if _is_email_token_used(str(claims.get("jti", "")), validated_repo):
        return 409, _wrap_action_page(
            "Approval Link Already Used",
            "This email approval link has already been submitted. Check the VulnFlow dashboard for the latest run status.",
        )

    cfg = SSOConfig.from_env()
    auth_user = session_user or (
        resolve_authenticated_user(headers or {}, config=cfg) if headers else None
    )
    reviewer_group = str(claims["reviewer_group"])
    if cfg.required:
        if auth_user is None:
            return _render_sso_login_gate_html(token, cfg)
        allowed, auth_reason = authorize_approver(
            auth_user,
            required_group=reviewer_group,
            expected_reviewer=str(claims.get("reviewer") or ""),
            db_check=_db_approver_checker(validated_repo),
            config=cfg,
        )
        if not allowed:
            return 403, _wrap_action_page(
                "Unauthorized Approver",
                f"Signed in as {auth_user.email}, but access was denied: {auth_reason}.",
                tone="error",
            )

    action = str(claims["action"])
    plan_ids: List[str] = [str(p) for p in claims["plan_ids"]]
    reviewer = auth_user.email if auth_user else str(claims["reviewer"])
    run_id = str(claims.get("run_id", ""))

    pending_by_id = {
        p.id: p for p in list_pending_approvals(repo_path=validated_repo)
    }
    plan_rows_data = [
        {
            "id": pid,
            "package": pending_by_id[pid].target_package if pid in pending_by_id else pid,
            "version": pending_by_id[pid].proposed_version if pid in pending_by_id else "",
            "risk_tier": pending_by_id[pid].risk_tier if pid in pending_by_id else "REVIEW",
        }
        for pid in plan_ids
    ]
    return 200, render_approval_confirmation_page(
        token=token,
        action=action,
        run_id=run_id,
        reviewer=reviewer,
        reviewer_group=reviewer_group,
        auth_provider=auth_user.provider if auth_user else None,
        plan_rows_data=plan_rows_data,
    )


def execute_email_action(
    *,
    token: str,
    decision: Optional[str] = None,
    selected_plan_ids: Optional[List[str]] = None,
    reason: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    session_user: Optional[AuthenticatedUser] = None,
) -> tuple[int, Dict[str, Any], str]:
    """Verify a signed email token on POST, enforce SSO/approver auth & replay protection, and record decisions."""
    try:
        claims = verify_email_action_token(token)
        validated_repo, _ = _validate_email_repo_target(str(claims.get("repo_path", ".")))
    except ApprovalTokenError as exc:
        return 401, {"error": str(exc)}, _wrap_action_page(
            "Invalid or Expired Approval Link", str(exc), tone="error"
        )
    except ApiSecurityError as exc:
        return 422, {"error": str(exc)}, _wrap_action_page(
            "Invalid Repository Path", str(exc), tone="error"
        )

    cfg = SSOConfig.from_env()
    auth_user = session_user or (
        resolve_authenticated_user(headers or {}, config=cfg) if headers else None
    )
    reviewer_group = str(claims["reviewer_group"])
    if cfg.required:
        if auth_user is None:
            status_code = 503 if cfg.backend == "unconfigured" else 401
            err_msg = (
                "Approval SSO provider is not configured"
                if cfg.backend == "unconfigured"
                else "SSO sign-in is required to execute this approval action"
            )
            _, gate_html = _render_sso_login_gate_html(token, cfg)
            return status_code, {"error": err_msg}, gate_html

        allowed, auth_reason = authorize_approver(
            auth_user,
            required_group=reviewer_group,
            expected_reviewer=str(claims.get("reviewer") or ""),
            db_check=_db_approver_checker(validated_repo),
            config=cfg,
        )
        if not allowed:
            audit_logger.log(
                run_id=str(claims.get("run_id") or "approval_auth"),
                event_type="APPROVAL_AUTH_DENIED",
                actor=auth_user.email,
                payload={
                    "repo_path": validated_repo,
                    "reviewer_group": reviewer_group,
                    "expected_reviewer": claims.get("reviewer"),
                    "auth_provider": auth_user.provider,
                    "reason": auth_reason,
                },
            )
            return 403, {"error": auth_reason}, _wrap_action_page(
                "Unauthorized Approver",
                f"Signed in as {auth_user.email}, but access was denied: {auth_reason}.",
                tone="error",
            )

    jti = str(claims.get("jti", ""))
    if _is_email_token_used(jti, validated_repo):
        return 409, {"error": "Approval token has already been used"}, _wrap_action_page(
            "Approval Link Already Used",
            "This approval action has already been recorded.",
        )

    token_action = str(claims["action"]).lower()
    if token_action in ("approve", "reject"):
        final_decision = token_action
    else:
        final_decision = (decision or "").lower().strip()
        if final_decision not in ("approve", "reject"):
            return 422, {"error": "Decision must be 'approve' or 'reject'"}, _wrap_action_page(
                "Invalid Decision",
                "Please select Approve or Reject.",
                tone="error",
            )

    allowed_ids = [str(p) for p in claims["plan_ids"]]
    if selected_plan_ids:
        unauthorized = [pid for pid in selected_plan_ids if pid not in allowed_ids]
        if unauthorized:
            return 403, {"error": "Selected plans exceed signed token scope"}, _wrap_action_page(
                "Unauthorized Plan Selection",
                "Selected plans do not match the signed token.",
                tone="error",
            )
        target_ids = list(dict.fromkeys(selected_plan_ids))
    else:
        target_ids = allowed_ids

    approved_flag = final_decision == "approve"
    clean_reason = (reason or "").strip() or (
        "Authorized via Email Digest" if approved_flag else "Rejected via Email Digest"
    )
    effective_reviewer = auth_user.email if auth_user else str(claims["reviewer"])
    if not _consume_email_token_atomically(
        jti=jti,
        exp=int(claims["exp"]),
        run_id=str(claims.get("run_id") or ""),
        repo_path=validated_repo,
        consumed_by_email=effective_reviewer,
    ):
        return 409, {"error": "Approval token has already been used"}, _wrap_action_page(
            "Approval Link Already Used",
            "This approval action has already been recorded.",
        )

    if auth_user is not None:
        audit_logger.log(
            run_id=str(claims.get("run_id") or "approval_auth"),
            event_type="APPROVAL_IDENTITY_VERIFIED",
            actor=auth_user.email,
            payload={
                "repo_path": validated_repo,
                "reviewer_group": reviewer_group,
                "auth_provider": auth_user.provider,
                "auth_subject": auth_user.user_id,
                "plan_ids": target_ids,
            },
        )

    batch_res = submit_batch_approval(
        plan_ids=target_ids,
        approved=approved_flag,
        reviewer=effective_reviewer,
        reviewer_group=reviewer_group,
        reason=clean_reason,
        repo_path=validated_repo,
        run_id=str(claims.get("run_id") or "") or None,
        git_ref=str(claims.get("git_ref") or "") or None,
        resume=True,
    )

    verb = "Approved" if approved_flag else "Rejected"
    result_html = render_approval_result_page(
        verb=verb,
        count=int(batch_res["count"]),
        reviewer=effective_reviewer,
        reviewer_group=str(claims["reviewer_group"]),
        batch_res=batch_res,
    )
    return 200, batch_res, result_html


def authorize_api_approval_actor(
    *,
    headers: Dict[str, str],
    reviewer_group: str,
    repo_path: str,
    requested_reviewer: str,
    api_token_authorized: bool,
) -> tuple[int, str, str]:
    """
    Validate caller identity for POST /api/approvals/{plan_id}.
    Returns (http_status, effective_reviewer, error_detail). status == 200 means allowed.
    """
    cfg = SSOConfig.from_env()
    auth_user = resolve_authenticated_user(headers, config=cfg)
    if auth_user is not None:
        allowed, reason = authorize_approver(
            auth_user,
            required_group=reviewer_group,
            db_check=_db_approver_checker(repo_path),
            config=cfg,
        )
        if not allowed:
            return 403, auth_user.email, reason
        return 200, auth_user.email, ""

    if api_token_authorized:
        return 200, requested_reviewer, ""

    if cfg.required:
        return 401, "", "SSO sign-in or a valid API bearer token is required"
    return 401, "", "Valid API bearer token required"
