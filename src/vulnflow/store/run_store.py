"""
src/vulnflow/store/run_store.py
Provides persistence operations for run state, history, and approval logs.
"""

from __future__ import annotations

import inspect
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from vulnflow.api.events import default_event_bus
from vulnflow.contracts.state import VulnFlowState
from vulnflow.store.supabase_store import SupabaseStore, log_or_raise

logger = logging.getLogger("vulnflow.store.run_store")


def _compute_severity_summary(findings: list[Any]) -> dict[str, int]:
    summary: dict[str, int] = {}
    for item in findings:
        if isinstance(item, dict):
            sev = str(item.get("severity") or "unknown").lower()
            summary[sev] = summary.get(sev, 0) + 1
    return summary


def _extract_lightweight_prs(prs_raw: Any) -> list[dict[str, Any]]:
    if not isinstance(prs_raw, list):
        return []
    result: list[dict[str, Any]] = []
    for pr in prs_raw:
        if isinstance(pr, dict):
            result.append(
                {
                    k: pr[k]
                    for k in ("title", "branch", "pr_url", "status")
                    if pr.get(k) is not None
                }
            )
    return result


def project_run_summary(run: dict[str, Any]) -> dict[str, Any]:
    """Project a full run record down to dashboard summary fields without evidence_snapshot."""
    snapshot = run.get("evidence_snapshot")
    snap = snapshot if isinstance(snapshot, dict) else {}
    terminal_status = str(run.get("terminal_status") or snap.get("terminal_status") or "unknown")
    prs = _extract_lightweight_prs(run.get("prs") if run.get("prs") is not None else snap.get("pull_requests"))

    branch = run.get("branch")
    if not branch and prs:
        branch = prs[0].get("branch")
    if not branch and isinstance(snap.get("created_branches"), list) and snap["created_branches"]:
        branch = str(snap["created_branches"][0])

    raw_findings = snap.get("findings")
    findings_list: list[Any] = raw_findings if isinstance(raw_findings, list) else []
    raw_deduped = snap.get("deduped_findings")
    deduped_list: list[Any] = raw_deduped if isinstance(raw_deduped, list) else []
    severity_summary = run.get("severity_summary")
    if not isinstance(severity_summary, dict):
        severity_summary = _compute_severity_summary(findings_list or deduped_list)

    findings_count = (
        int(run["findings_count"])
        if run.get("findings_count") is not None
        else len(findings_list)
    )
    deduped_count = (
        int(run["deduped_findings_count"])
        if run.get("deduped_findings_count") is not None
        else (len(deduped_list) or findings_count)
    )
    root_cause_count = (
        int(run["root_cause_count"])
        if run.get("root_cause_count") is not None
        else len(snap.get("root_cause_groups") or [])
    )
    raw_plans = snap.get("plans")
    plans_list: list[Any] = raw_plans if isinstance(raw_plans, list) else []
    raw_fallback_plans = run.get("plans")
    fallback_plans: list[Any] = raw_fallback_plans if isinstance(raw_fallback_plans, list) else []
    plans_count = (
        int(run["plans_count"])
        if run.get("plans_count") is not None
        else (len(plans_list) or len(fallback_plans))
    )
    approved_count = (
        int(run["approved_count"])
        if run.get("approved_count") is not None
        else len(snap.get("approved_plans") or [])
    )
    pending_count = (
        int(run["pending_count"])
        if run.get("pending_count") is not None
        else len(snap.get("pending_approval_plans") or [])
    )
    fixes_applied = (
        int(run["fixes_applied"])
        if run.get("fixes_applied") is not None
        else len(snap.get("patches") or [])
    )
    prs_count = (
        int(run["prs_count"])
        if run.get("prs_count") is not None
        else len(prs)
    )

    plan_lifecycles = run.get("plan_lifecycles")
    if not isinstance(plan_lifecycles, dict):
        plan_lifecycles = {
            str(p.get("id")): str(p.get("lifecycle_status") or "proposed")
            for p in plans_list
            if isinstance(p, dict) and p.get("id")
        }

    created_at = run.get("created_at")
    updated_at = run.get("updated_at") or created_at
    has_report = run.get("has_report")
    if has_report is None:
        has_report = terminal_status not in {"queued", "running"}

    return {
        "run_id": str(run.get("run_id") or ""),
        "repo_path": str(run.get("repo_path") or snap.get("repo_path") or "workspace"),
        "branch": branch,
        "terminal_status": terminal_status,
        "exit_code": None if terminal_status in {"queued", "running"} else run.get("exit_code"),
        "mode": run.get("mode") or snap.get("mode") or "pr",
        "ecosystem": run.get("ecosystem") or snap.get("ecosystem"),
        "findings_count": findings_count,
        "deduped_findings_count": deduped_count,
        "root_cause_count": root_cause_count,
        "plans_count": plans_count,
        "approved_count": approved_count,
        "pending_count": pending_count,
        "fixes_applied": fixes_applied,
        "prs_count": prs_count,
        "prs": prs,
        "severity_summary": severity_summary,
        "blocking_reason": run.get("blocking_reason") if run.get("blocking_reason") is not None else snap.get("blocking_reason"),
        "reconcile_outcome": run.get("reconcile_outcome") if run.get("reconcile_outcome") is not None else snap.get("reconcile_outcome"),
        "plan_lifecycles": plan_lifecycles,
        "has_report": bool(has_report),
        "created_at": created_at,
        "updated_at": updated_at,
    }


def slice_run_section(
    run_data: dict[str, Any],
    section: str,
    *,
    offset: int = 0,
    limit: int = 20,
    severity: str | None = None,
) -> dict[str, Any] | None:
    """Slice one on-demand detail section from a full run dict."""
    summary = project_run_summary(run_data)
    snap = run_data.get("evidence_snapshot")
    evidence = snap if isinstance(snap, dict) else {}
    safe_offset = max(0, offset)
    safe_limit = min(max(1, limit), 200)
    run_id = summary["run_id"]

    if section == "overview":
        from vulnflow.observability.langsmith_tracer import langsmith_tracer

        stored_trace_url = next(
            (
                ev.get("payload", {}).get("trace_url")
                for ev in reversed(evidence.get("audit_events") or [])
                if isinstance(ev, dict)
                and ev.get("event_type") == "LANGSMITH_TRACE_LINKED"
                and isinstance(ev.get("payload"), dict)
                and ev["payload"].get("trace_url")
            ),
            None,
        )
        return {
            **summary,
            "scanner": evidence.get("scanner", "trivy"),
            "current_node": evidence.get("current_node"),
            "error": evidence.get("error"),
            "exception_ticket": evidence.get("exception_ticket"),
            "reconcile_outcomes": run_data.get("reconcile_outcomes") or evidence.get("reconcile_outcomes") or {},
            "trace_url": stored_trace_url or langsmith_tracer.get_run_url(run_id),
        }

    if section == "findings":
        raw_findings = [
            f for f in (evidence.get("findings") or []) if isinstance(f, dict)
        ]
        if severity:
            target_sev = severity.strip().lower()
            raw_findings = [
                f for f in raw_findings if str(f.get("severity") or "").lower() == target_sev
            ]
        total = len(raw_findings)
        items = raw_findings[safe_offset : safe_offset + safe_limit]
        return {
            "run_id": run_id,
            "items": items,
            "total": total,
            "offset": safe_offset,
            "limit": safe_limit,
        }

    if section == "plans":
        raw_plans = [p for p in (evidence.get("plans") or []) if isinstance(p, dict)]
        if not raw_plans and isinstance(run_data.get("plans"), list):
            raw_plans = [p for p in run_data["plans"] if isinstance(p, dict)]
        total = len(raw_plans)
        items = raw_plans[safe_offset : safe_offset + safe_limit]
        return {
            "run_id": run_id,
            "items": items,
            "total": total,
            "offset": safe_offset,
            "limit": safe_limit,
        }

    if section == "logs":
        patches = [p for p in (evidence.get("patches") or []) if isinstance(p, dict)]
        total = len(patches)
        return {
            "run_id": run_id,
            "patches": patches[safe_offset : safe_offset + safe_limit],
            "test_results": evidence.get("test_results") or [],
            "created_branches": evidence.get("created_branches") or [],
            "total": total,
            "offset": safe_offset,
            "limit": safe_limit,
        }

    if section == "verification":
        items = [v for v in (evidence.get("verification_results") or []) if isinstance(v, dict)]
        total = len(items)
        return {
            "run_id": run_id,
            "items": items[safe_offset : safe_offset + safe_limit],
            "reconciliations": evidence.get("reconciliations") or [],
            "total": total,
            "offset": safe_offset,
            "limit": safe_limit,
        }

    if section == "audit":
        items = [a for a in (evidence.get("audit_events") or []) if isinstance(a, dict)]
        total = len(items)
        return {
            "run_id": run_id,
            "items": items[safe_offset : safe_offset + safe_limit],
            "total": total,
            "offset": safe_offset,
            "limit": safe_limit,
        }

    if section == "dependencies":
        def _slim_finding(f: dict[str, Any]) -> dict[str, Any]:
            raw_loc = f.get("location")
            loc: dict[str, Any] = raw_loc if isinstance(raw_loc, dict) else {}
            return {
                "id": f.get("id"),
                "type": f.get("type"),
                "package": f.get("package"),
                "location": {"dependency_path": loc.get("dependency_path") or []},
            }

        return {
            "run_id": run_id,
            "findings": [_slim_finding(f) for f in (evidence.get("findings") or []) if isinstance(f, dict)],
            "deduped_findings": [_slim_finding(f) for f in (evidence.get("deduped_findings") or []) if isinstance(f, dict)],
            "root_cause_groups": evidence.get("root_cause_groups") or [],
            "plans": [
                {"id": p.get("id"), "root_cause_id": p.get("root_cause_id")}
                for p in (evidence.get("plans") or [])
                if isinstance(p, dict)
            ],
            "audit_events": [
                a
                for a in (evidence.get("audit_events") or [])
                if isinstance(a, dict) and a.get("event_type") == "GRAPH_RAG_CONTEXT_BUILT"
            ],
        }

    return None


def _matches_status_filter(run: dict[str, Any], status: str | None) -> bool:
    if not status or status.lower() == "all":
        return True
    norm = status.strip().lower()
    t_status = str(run.get("terminal_status") or "").lower()
    exit_code = run.get("exit_code")
    if norm == "completed":
        return exit_code == 0 or t_status in {"completed", "verified"}
    if norm in {"pending_approval", "awaiting_review"}:
        return exit_code == 10 or t_status == "pending_approval"
    if norm == "blocked":
        return exit_code == 20 or t_status in {"blocked", "blocked_policy"}
    if norm == "active":
        return t_status in {"queued", "running"} or exit_code is None
    if norm == "failed":
        return exit_code in {1, 30} or t_status in {"failed", "error", "failed_verification"}
    return t_status == norm


class RunStore:
    """Manages persistence and retrieval of VulnFlow remediation runs."""

    def __init__(self, base_dir: str = ".vulnflow/runs") -> None:
        self.base_dir = Path(base_dir)
        self._memory_runs: dict[str, dict[str, Any]] = {}
        self.last_list_info: dict[str, Any] = {
            "source": "local",
            "supabase_status": "not_configured",
            "error": None,
        }

    def save_run(self, state: VulnFlowState) -> None:
        """Save a run summary plus evidence required for later report reconstruction."""
        findings = []
        for finding in state.findings:
            item = finding.to_dict()
            item["raw_ref"] = ""
            item["metadata"] = {}
            findings.append(item)
        deduped = []
        for finding in state.deduped_findings:
            item = finding.to_dict()
            item["raw_ref"] = ""
            item["metadata"] = {}
            deduped.append(item)
        now_ms = time.time() * 1000
        created_at = getattr(state, "created_at", None) or now_ms
        lightweight_prs = _extract_lightweight_prs(state.pull_requests)
        branch = lightweight_prs[0].get("branch") if lightweight_prs else None
        if not branch and state.created_branches:
            branch = str(state.created_branches[0])
        severity_summary = _compute_severity_summary(findings or deduped)

        evidence_snapshot = {
            "run_id": state.run_id,
            "repo_path": state.repo_path,
            "report_path": state.report_path,
            "scanner": state.scanner,
            "mode": state.mode,
            "ecosystem": state.ecosystem,
            "current_node": state.current_node,
            "findings": findings,
            "deduped_findings": deduped,
            "root_cause_groups": state.root_cause_groups,
            "plans": [plan.to_dict() for plan in state.plans],
            "approved_plans": [plan.to_dict() for plan in state.approved_plans],
            "rejected_plans": [plan.to_dict() for plan in state.rejected_plans],
            "pending_approval_plans": [plan.to_dict() for plan in state.pending_approval_plans],
            "patches": state.patches,
            "created_branches": state.created_branches,
            "test_results": state.test_results,
            "pull_requests": state.pull_requests,
            "verification_results": state.verification_results,
            "audit_events": state.audit_events,
            "error": state.error,
            "blocking_reason": state.blocking_reason,
            "exception_ticket": state.exception_ticket,
            "reconcile_outcome": state.reconcile_outcome,
            "reconcile_outcomes": state.reconcile_outcomes,
            "reconciliations": state.reconciliations,
            "exit_code": None if state.terminal_status == "queued" else state.exit_code,
            "terminal_status": state.terminal_status,
        }
        data = {
            "run_id": state.run_id,
            "terminal_status": state.terminal_status,
            "reconcile_outcome": state.reconcile_outcome,
            "reconcile_outcomes": state.reconcile_outcomes,
            "plan_lifecycles": {p.id: p.lifecycle_status for p in state.plans},
            "plans": [
                {
                    "id": p.id,
                    "plan_key": p.plan_key,
                    "fingerprint": p.fingerprint,
                    "target_package": p.target_package,
                    "lifecycle_status": p.lifecycle_status,
                    "reconcile_outcome": p.reconcile_outcome,
                    "pr_number": p.existing_pr_number,
                    "pr_url": p.existing_pr_url,
                }
                for p in state.plans
            ],
            "exit_code": None if state.terminal_status == "queued" else state.exit_code,
            "repo_path": state.repo_path,
            "branch": branch,
            "mode": state.mode,
            "ecosystem": state.ecosystem,
            "findings_count": len(state.findings),
            "deduped_findings_count": len(state.deduped_findings),
            "root_cause_count": len(state.root_cause_groups),
            "plans_count": len(state.plans),
            "approved_count": len(state.approved_plans),
            "pending_count": len(state.pending_approval_plans),
            "fixes_applied": len(state.patches),
            "prs_count": len(state.pull_requests),
            "prs": lightweight_prs,
            "severity_summary": severity_summary,
            "blocking_reason": state.blocking_reason,
            "has_report": state.terminal_status not in {"queued", "running"},
            "created_at": created_at,
            "updated_at": now_ms,
            "evidence_snapshot": evidence_snapshot,
        }
        self._memory_runs[state.run_id] = data

        store = SupabaseStore.from_env()
        if store is not None:
            try:
                store.save_checkpoint(state)
            except Exception as exc:
                log_or_raise(store, "run checkpoint save", exc)
            finally:
                default_event_bus.publish(
                    "run_changed",
                    entity_type="run",
                    entity_id=state.run_id,
                    status=state.terminal_status,
                    repo=state.repo_path,
                )
            return

        try:
            self.base_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.base_dir.parent, 0o755)
                os.chmod(self.base_dir, 0o755)
            except OSError:
                pass
            run_file = self.base_dir / f"{state.run_id}.json"
            with open(run_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            try:
                os.chmod(run_file, 0o644)
            except OSError:
                pass
        except (OSError, TypeError, ValueError) as exc:
            logger.warning("Could not persist run to disk: %s", exc)
        finally:
            default_event_bus.publish(
                "run_changed",
                entity_type="run",
                entity_id=state.run_id,
                status=state.terminal_status,
                repo=state.repo_path,
            )

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        """Retrieve a complete run by its ID."""
        store = SupabaseStore.from_env()
        if store is not None:
            try:
                remote = store.get_run(run_id)
                if remote is not None:
                    return remote
            except Exception as exc:
                log_or_raise(store, "run lookup", exc)
            return self._memory_runs.get(run_id)

        if run_id in self._memory_runs:
            return self._memory_runs[run_id]

        run_file = self.base_dir / f"{run_id}.json"
        if run_file.exists():
            try:
                with open(run_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                    if not isinstance(loaded, dict):
                        return None
                    data: dict[str, Any] = loaded
                    self._memory_runs[run_id] = data
                    return data
            except (OSError, json.JSONDecodeError) as exc:
                logger.debug("Could not read persisted run %s: %s", run_id, exc)
        return None

    def get_run_section(
        self,
        run_id: str,
        section: str,
        *,
        offset: int = 0,
        limit: int = 10,
        severity: str | None = None,
    ) -> dict[str, Any] | None:
        """Retrieve a single on-demand section of a run with pagination."""
        store = SupabaseStore.from_env()
        if store is not None:
            try:
                remote_section = store.get_run_section(
                    run_id,
                    section,
                    offset=offset,
                    limit=limit,
                    severity=severity,
                )
                if remote_section is not None:
                    return remote_section
            except Exception as exc:
                log_or_raise(store, f"run section {section}", exc)

        run_data = self.get_run(run_id)
        if not run_data:
            return None
        return slice_run_section(
            run_data,
            section,
            offset=offset,
            limit=limit,
            severity=severity,
        )

    def _load_local_runs(self) -> list[dict[str, Any]]:
        runs: dict[str, dict[str, Any]] = dict(self._memory_runs)

        search_dirs = [self.base_dir]
        if self.base_dir == Path(".vulnflow/runs"):
            repo_runs = Path(__file__).resolve().parents[3] / ".vulnflow" / "runs"
            if repo_runs != self.base_dir.resolve():
                search_dirs.append(repo_runs)
        search_dirs.extend([Path("../../test-vulnflow-repo/.vulnflow"), Path("../test-vulnflow-repo/.vulnflow"), Path(".vulnflow")])
        for s_dir in search_dirs:
            if s_dir.exists():
                for f in s_dir.glob("*.json"):
                    r_id = f.stem.replace("state_", "")
                    if "state_RUN-" in f.name and r_id not in runs:
                        try:
                            with open(f, "r", encoding="utf-8") as fp:
                                st_data = json.load(fp)
                            runs[r_id] = {
                                "run_id": r_id,
                                "terminal_status": st_data.get("terminal_status", "pending_approval"),
                                "exit_code": st_data.get("exit_code", 10),
                                "repo_path": st_data.get("repo_path", "../../test-vulnflow-repo"),
                                "mode": st_data.get("mode", "pr"),
                                "ecosystem": st_data.get("ecosystem"),
                                "findings_count": len(st_data.get("findings", [])),
                                "deduped_findings_count": len(st_data.get("deduped_findings", [])),
                                "root_cause_count": len(st_data.get("root_cause_groups", [])),
                                "plans_count": len(st_data.get("plans", [])),
                                "approved_count": len(st_data.get("approved_plans", [])),
                                "pending_count": len(st_data.get("pending_approval_plans", [])),
                                "fixes_applied": len(st_data.get("patches", [])),
                                "prs_count": len(st_data.get("pull_requests", [])),
                                "prs": _extract_lightweight_prs(st_data.get("pull_requests", [])),
                                "blocking_reason": st_data.get("blocking_reason"),
                                "created_at": f.stat().st_mtime * 1000,
                                "updated_at": f.stat().st_mtime * 1000,
                                "evidence_snapshot": st_data,
                            }
                        except (OSError, json.JSONDecodeError, AttributeError) as exc:
                            logger.debug("Could not read legacy run %s: %s", f, exc)
                    elif f.name.startswith("RUN-") and r_id not in runs:
                        try:
                            with open(f, "r", encoding="utf-8") as fp:
                                item = json.load(fp)
                                if not item.get("created_at"):
                                    item["created_at"] = f.stat().st_mtime * 1000
                                runs[r_id] = item
                        except (OSError, json.JSONDecodeError, AttributeError) as exc:
                            logger.debug("Could not read run %s: %s", f, exc)

        return sorted(runs.values(), key=lambda r: r.get("created_at", 0), reverse=True)

    def list_runs(self, limit: int = 20, *, include_evidence: bool = False) -> list[dict[str, Any]]:
        """List runs ordered by most recent. Returns lightweight summaries unless include_evidence=True."""
        store = SupabaseStore.from_env()
        supabase_failed = False
        if store is not None:
            runs_by_id: dict[str, dict[str, Any]] = {}
            try:
                sig = inspect.signature(store.list_runs)
                if "include_evidence" in sig.parameters:
                    remote_runs = store.list_runs(limit=limit, include_evidence=include_evidence)
                else:
                    remote_runs = store.list_runs(limit=limit)
                for item in remote_runs:
                    rid = str(item.get("run_id") or "")
                    if rid:
                        runs_by_id[rid] = item if include_evidence else project_run_summary(item)
                for rid, mem in self._memory_runs.items():
                    if rid not in runs_by_id and mem.get("terminal_status") in {"queued", "running"}:
                        runs_by_id[rid] = mem if include_evidence else project_run_summary(mem)
                sorted_runs = sorted(
                    runs_by_id.values(), key=lambda r: r.get("created_at", 0), reverse=True
                )
                self.last_list_info = {
                    "source": "supabase",
                    "supabase_status": "checked",
                    "error": None,
                }
                return sorted_runs[:limit]
            except Exception as exc:
                log_or_raise(store, "run list", exc)
                supabase_failed = True
                self.last_list_info = {
                    "source": "local_fallback",
                    "supabase_status": "unavailable",
                    "error": str(exc),
                }
        if not supabase_failed:
            self.last_list_info = {
                "source": "local",
                "supabase_status": "not_configured",
                "error": None,
            }

        sorted_runs = self._load_local_runs()[:limit]
        if include_evidence:
            return sorted_runs
        return [project_run_summary(item) for item in sorted_runs]

    def list_runs_paginated(
        self,
        *,
        limit: int = 10,
        offset: int = 0,
        status: str | None = None,
        repo: str | None = None,
        query: str | None = None,
    ) -> dict[str, Any]:
        """Return a paginated slice of lightweight run summaries with total count."""
        safe_limit = min(max(1, limit), 100)
        safe_offset = max(0, offset)
        store = SupabaseStore.from_env()
        supabase_failed = False

        if store is not None:
            try:
                page_res = store.list_runs_paginated(
                    limit=safe_limit,
                    offset=safe_offset,
                    repo_filter=repo,
                    status=status,
                    query_text=query,
                )
                runs = [project_run_summary(r) for r in page_res.get("runs") or []]
                raw_total = page_res.get("total")
                total = int(raw_total) if raw_total is not None else len(runs)
                if safe_offset == 0:
                    seen_ids = {r["run_id"] for r in runs}
                    active_mem = [
                        project_run_summary(mem)
                        for rid, mem in self._memory_runs.items()
                        if rid not in seen_ids
                        and mem.get("terminal_status") in {"queued", "running"}
                        and _matches_status_filter(mem, status)
                    ]
                    if active_mem:
                        runs = (active_mem + runs)[:safe_limit]
                        total += len(active_mem)
                self.last_list_info = {
                    "source": "supabase",
                    "supabase_status": "checked",
                    "error": None,
                }
                return {"runs": runs, "total": total}
            except Exception as exc:
                log_or_raise(store, "paginated run list", exc)
                supabase_failed = True
                self.last_list_info = {
                    "source": "local_fallback",
                    "supabase_status": "unavailable",
                    "error": str(exc),
                }

        if not supabase_failed:
            self.last_list_info = {
                "source": "local",
                "supabase_status": "not_configured",
                "error": None,
            }

        all_local = [project_run_summary(r) for r in self._load_local_runs()]
        clean_repo = (repo or "").strip().lower()
        clean_query = (query or "").strip().lower()
        filtered = []
        for item in all_local:
            if not _matches_status_filter(item, status):
                continue
            if clean_repo and clean_repo not in item["repo_path"].lower():
                continue
            if clean_query and not (
                clean_query in item["run_id"].lower()
                or clean_query in item["repo_path"].lower()
                or (item.get("branch") and clean_query in str(item["branch"]).lower())
            ):
                continue
            filtered.append(item)

        total = len(filtered)
        page_items = filtered[safe_offset : safe_offset + safe_limit]
        return {"runs": page_items, "total": total}

    def get_metrics_runs(self, limit: int = 500) -> list[dict[str, Any]]:
        """Fetch run records for Metrics aggregation without raw findings or patch diffs."""
        store = SupabaseStore.from_env()
        if store is not None:
            try:
                runs = store.get_metrics_runs(limit=limit)
                self.last_list_info = {
                    "source": "supabase",
                    "supabase_status": "checked",
                    "error": None,
                }
                return runs
            except Exception as exc:
                log_or_raise(store, "metrics run list", exc)
                self.last_list_info = {
                    "source": "local_fallback",
                    "supabase_status": "unavailable",
                    "error": str(exc),
                }
        else:
            self.last_list_info = {
                "source": "local",
                "supabase_status": "not_configured",
                "error": None,
            }

        try:
            sig = inspect.signature(self.list_runs)
            if "include_evidence" in sig.parameters:
                return self.list_runs(limit=limit, include_evidence=True)
        except (TypeError, ValueError):
            pass
        return self.list_runs(limit=limit)


default_run_store = RunStore()
