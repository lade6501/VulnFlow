"""
api/routes/metrics.py
API endpoints providing aggregate remediation, executive cost/ROI, and LLM insight analytics.
"""

from __future__ import annotations

import json
import logging
import math
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable

from pydantic import BaseModel, Field

from vulnflow.core.sanitization import delimit_untrusted_content, detect_prompt_injection
from vulnflow.llm import LLMClient, LLMError, LLMMessage, RedactionGuard, create_llm_client
from vulnflow.observability.langsmith_tracer import langsmith_tracer
from vulnflow.store.run_store import default_run_store

logger = logging.getLogger("vulnflow.api.metrics")

DEFAULT_ROI_ASSUMPTIONS: dict[str, float] = {
    "engineer_hourly_rate_usd": 125.0,
    "hours_per_verified_fix": 2.5,
    "hours_per_deduped_triage": 0.25,
    "hours_per_policy_block": 0.5,
}

_INTERACTIVE_SPEND: dict[str, Any] = {
    "calls": 0,
    "prompt_tokens": 0,
    "completion_tokens": 0,
    "total_tokens": 0,
    "cost_usd": 0.0,
    "by_provider_model": {},
}

_BRIEF_CACHE: dict[str, dict[str, Any]] = {}


class ExecutiveBriefOutput(BaseModel):
    """Structured executive brief synthesized from live metrics and approval backlog."""

    headline: str = Field(max_length=240)
    cost_and_roi_takeaway: str = Field(max_length=420)
    top_risks: list[str] = Field(default_factory=list, max_length=4)
    recommended_actions: list[str] = Field(default_factory=list, max_length=4)
    approval_priority_note: str = Field(max_length=360)


def _number(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        return number if math.isfinite(number) else None
    return None


def _int_num(value: Any) -> int:
    num = _number(value)
    return int(num) if num is not None and num >= 0 else 0


def _timestamp(value: Any) -> float | None:
    number = _number(value)
    if number is not None:
        return number / 1000.0 if number > 10_000_000_000 else number
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _percent(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round((numerator / denominator) * 100.0, 1)


def _round_ratio(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 2)


def _snapshot(run: dict[str, Any]) -> dict[str, Any]:
    value = run.get("evidence_snapshot")
    return value if isinstance(value, dict) else {}


def _run_duration_seconds(snapshot: dict[str, Any]) -> float | None:
    timestamps = [
        ts
        for event in snapshot.get("audit_events") or []
        if isinstance(event, dict) and (ts := _timestamp(event.get("timestamp"))) is not None
    ]
    if len(timestamps) < 2:
        return None
    duration = max(timestamps) - min(timestamps)
    return duration if duration >= 0 else None


def _normalize_assumptions(raw: dict[str, Any] | None) -> dict[str, float]:
    merged = dict(DEFAULT_ROI_ASSUMPTIONS)
    if not isinstance(raw, dict):
        return merged
    for key, default_val in DEFAULT_ROI_ASSUMPTIONS.items():
        num = _number(raw.get(key))
        if num is not None and 0.0 <= num <= 10_000.0:
            merged[key] = round(num, 2)
        else:
            merged[key] = default_val
    return merged


def _record_interactive_usage(response: Any) -> dict[str, Any]:
    usage = getattr(response, "usage", None)
    prompt_tokens = _int_num(getattr(usage, "prompt_tokens", 0))
    completion_tokens = _int_num(getattr(usage, "completion_tokens", 0))
    total_tokens = _int_num(getattr(usage, "total_tokens", 0)) or (
        prompt_tokens + completion_tokens
    )
    cost_usd = _number(getattr(usage, "cost_estimate_usd", 0.0)) or 0.0
    provider = str(getattr(response, "provider", None) or "llm")
    model = str(getattr(response, "model", None) or "default")

    _INTERACTIVE_SPEND["calls"] += 1
    _INTERACTIVE_SPEND["prompt_tokens"] += prompt_tokens
    _INTERACTIVE_SPEND["completion_tokens"] += completion_tokens
    _INTERACTIVE_SPEND["total_tokens"] += total_tokens
    _INTERACTIVE_SPEND["cost_usd"] = round(
        float(_INTERACTIVE_SPEND["cost_usd"]) + cost_usd, 6
    )

    pm_key = f"{provider}::{model}"
    bucket = _INTERACTIVE_SPEND["by_provider_model"].setdefault(
        pm_key,
        {
            "provider": provider,
            "model": model,
            "calls": 0,
            "cached_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "cost_usd": 0.0,
        },
    )
    bucket["calls"] += 1
    bucket["prompt_tokens"] += prompt_tokens
    bucket["completion_tokens"] += completion_tokens
    bucket["total_tokens"] += total_tokens
    bucket["cost_usd"] = round(float(bucket["cost_usd"]) + cost_usd, 6)

    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
        "cost_usd": round(cost_usd, 6),
    }


def _load_latest_evaluation(results_dir: Path | None = None) -> dict[str, Any] | None:
    """Load a generated F35 artifact when one exists; never manufacture eval results."""
    dirs = (
        [results_dir]
        if results_dir is not None
        else [
            Path("evals/results"),
            Path(__file__).resolve().parent.parent.parent / "evals" / "results",
        ]
    )
    candidates: list[Path] = []
    for d in dirs:
        if d.exists():
            candidates.extend(d.glob("*.json"))
    candidates.sort(key=lambda item: item.stat().st_mtime, reverse=True)
    for candidate in candidates:
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict):
            return {"artifact": str(candidate), **payload}
    return None


def _extract_pending_items() -> list[dict[str, Any]]:
    """Best-effort fetch of lightweight pending approval summaries without raising on metrics reads."""
    try:
        from api.routes.approvals import get_approval_summary

        queue = get_approval_summary()
        items: list[dict[str, Any]] = []
        for plan in queue.plans:
            items.append(
                {
                    "id": plan.id,
                    "repo": plan.repo,
                    "target_package": plan.target_package,
                    "current_version": plan.current_version,
                    "proposed_version": plan.proposed_version,
                    "action": plan.action,
                    "risk_tier": plan.risk_tier,
                    "created_at": plan.created_at,
                }
            )
        return items
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not load pending approval summary for metrics: %s", exc)
        return []


def build_metrics(
    runs: Iterable[dict[str, Any]],
    *,
    pending_approvals: Iterable[dict[str, Any]] | None = None,
    data_health: dict[str, Any] | None = None,
    assumptions: dict[str, Any] | None = None,
    include_interactive_spend: bool = False,
) -> dict[str, Any]:
    """Compute evidence-backed dashboard, executive spend, and ROI metrics."""
    run_list = [run for run in runs if isinstance(run, dict)]
    pending_list = (
        [item for item in pending_approvals if isinstance(item, dict)]
        if pending_approvals is not None
        else []
    )
    roi_assumptions = _normalize_assumptions(assumptions)

    findings_total = 0
    deduped_total = 0
    plan_total = 0
    auto_plans = 0
    review_plans = 0
    blocked_plans = 0
    self_corrected_plans: set[tuple[str, str]] = set()
    policy_violations = 0
    attempted_auto_plans = 0
    verified_auto_plans = 0
    attempted_fixes = 0
    failed_fixes = 0
    verified_durations: list[float] = []
    total_cost = 0.0
    cost_observations = 0
    prompt_tokens_total = 0
    completion_tokens_total = 0
    total_tokens_sum = 0
    llm_calls_total = 0
    cached_llm_calls = 0

    ecosystem_counts: dict[str, dict[str, int]] = {}
    repo_stats: dict[str, dict[str, Any]] = {}
    package_stats: dict[str, dict[str, Any]] = {}
    provider_model_spend: dict[str, dict[str, Any]] = {}
    seen_batch_calls: set[tuple[str, str]] = set()

    def _record_llm_telemetry(
        run_id: str,
        enrichment: dict[str, Any],
        *,
        from_audit: bool = False,
    ) -> None:
        nonlocal total_cost, cost_observations, prompt_tokens_total
        nonlocal completion_tokens_total, total_tokens_sum, llm_calls_total, cached_llm_calls

        state = str(enrichment.get("state") or "").lower()
        is_cached = bool(enrichment.get("cached")) or state == "cached"
        call_id = str(enrichment.get("call_id") or "")
        provider = str(enrichment.get("provider") or "unknown")
        model = str(enrichment.get("model") or "unknown")

        if is_cached and not enrichment.get("estimated_cost_usd"):
            cached_llm_calls += 1
            if provider != "unknown" or model != "unknown":
                pm_key = f"{provider}::{model}"
                bucket = provider_model_spend.setdefault(
                    pm_key,
                    {
                        "provider": provider,
                        "model": model,
                        "calls": 0,
                        "cached_calls": 0,
                        "prompt_tokens": 0,
                        "completion_tokens": 0,
                        "total_tokens": 0,
                        "cost_usd": 0.0,
                    },
                )
                bucket["cached_calls"] += 1
            return

        if call_id and (run_id, call_id) in seen_batch_calls:
            # Avoid double-counting a shared batch call across plans or audit events.
            if not from_audit:
                return
            return

        batch_cost = _number(enrichment.get("batch_cost_usd"))
        plan_cost = _number(enrichment.get("estimated_cost_usd"))
        effective_cost = batch_cost if (call_id and batch_cost is not None) else plan_cost

        p_tok = _int_num(enrichment.get("prompt_tokens"))
        c_tok = _int_num(enrichment.get("completion_tokens"))
        t_tok = _int_num(enrichment.get("total_tokens")) or (p_tok + c_tok)

        if effective_cost is None and t_tok == 0:
            return

        if call_id:
            seen_batch_calls.add((run_id, call_id))

        llm_calls_total += 1
        if is_cached:
            cached_llm_calls += 1

        prompt_tokens_total += p_tok
        completion_tokens_total += c_tok
        total_tokens_sum += t_tok

        if effective_cost is not None:
            total_cost += effective_cost
            cost_observations += 1

        pm_key = f"{provider}::{model}"
        bucket = provider_model_spend.setdefault(
            pm_key,
            {
                "provider": provider,
                "model": model,
                "calls": 0,
                "cached_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cost_usd": 0.0,
            },
        )
        bucket["calls"] += 1
        if is_cached:
            bucket["cached_calls"] += 1
        bucket["prompt_tokens"] += p_tok
        bucket["completion_tokens"] += c_tok
        bucket["total_tokens"] += t_tok
        if effective_cost is not None:
            bucket["cost_usd"] = round(float(bucket["cost_usd"]) + effective_cost, 6)

    for run in run_list:
        run_id = str(run.get("run_id") or "unknown")
        repo_name = str(run.get("repo_path") or "workspace").strip() or "workspace"
        snapshot = _snapshot(run)
        findings = snapshot.get("findings") or []
        deduped = snapshot.get("deduped_findings") or []
        plans = snapshot.get("plans") or []
        patches = snapshot.get("patches") or []
        verification_results = snapshot.get("verification_results") or []
        audit_events = snapshot.get("audit_events") or []

        findings_count = (
            len(findings)
            if isinstance(snapshot.get("findings"), list)
            else int(run.get("findings_count") or 0)
        )
        deduped_count = (
            len(deduped)
            if isinstance(snapshot.get("deduped_findings"), list)
            else findings_count
        )
        findings_total += findings_count
        deduped_total += deduped_count

        repo_bucket = repo_stats.setdefault(
            repo_name,
            {
                "repo": repo_name,
                "runs": 0,
                "findings": 0,
                "plans": 0,
                "verified_fixes": 0,
                "pending_approvals": 0,
                "blocked": 0,
            },
        )
        repo_bucket["runs"] += 1
        repo_bucket["findings"] += findings_count
        repo_bucket["plans"] += len(plans)

        ecosystem = str(snapshot.get("ecosystem") or "unknown").lower()
        ecosystem_bucket = ecosystem_counts.setdefault(ecosystem, {"runs": 0, "plans": 0})
        ecosystem_bucket["runs"] += 1
        ecosystem_bucket["plans"] += len(plans)

        patched_ids = {
            str(patch.get("plan_id"))
            for patch in patches
            if isinstance(patch, dict) and patch.get("plan_id")
        }
        run_verified = bool(verification_results) and all(
            isinstance(result, dict) and result.get("verified") is True
            for result in verification_results
        )

        if patched_ids:
            attempted_fixes += len(patched_ids)
            if not run_verified:
                failed_fixes += len(patched_ids)
            else:
                repo_bucket["verified_fixes"] += len(patched_ids)
                if (duration := _run_duration_seconds(snapshot)) is not None:
                    verified_durations.append(duration)

        seen_plan_enrichments: set[str] = set()
        for plan in plans:
            if not isinstance(plan, dict):
                continue
            plan_total += 1
            tier = str(plan.get("risk_tier") or "unknown").lower()
            policy = plan.get("policy_result") or {}
            policy_status = (
                str(policy.get("status") or "unknown").lower()
                if isinstance(policy, dict)
                else "unknown"
            )
            if tier == "auto":
                auto_plans += 1
            elif tier == "review":
                review_plans += 1
            if tier == "blocked" or policy_status in {"blocked", "denied", "rejected"}:
                blocked_plans += 1
                repo_bucket["blocked"] += 1

            pkg_name = str(
                plan.get("target_package") or plan.get("root_cause_id") or "unknown"
            )
            pkg_bucket = package_stats.setdefault(
                pkg_name,
                {"package": pkg_name, "plans": 0, "auto": 0, "review": 0, "blocked": 0},
            )
            pkg_bucket["plans"] += 1
            if tier == "auto":
                pkg_bucket["auto"] += 1
            elif tier == "review":
                pkg_bucket["review"] += 1
            if tier == "blocked" or policy_status in {"blocked", "denied", "rejected"}:
                pkg_bucket["blocked"] += 1

            plan_id = str(plan.get("id") or "")
            if plan_id in patched_ids:
                if tier == "auto":
                    attempted_auto_plans += 1
                    if run_verified:
                        verified_auto_plans += 1
                if policy_status in {"blocked", "denied", "rejected"}:
                    policy_violations += 1

            enrichment = plan.get("llm_enrichment")
            if isinstance(enrichment, dict):
                if plan_id:
                    seen_plan_enrichments.add(plan_id)
                _record_llm_telemetry(run_id, enrichment, from_audit=False)

        for event in audit_events:
            if not isinstance(event, dict):
                continue
            event_type = event.get("event_type")
            payload = event.get("payload") or {}
            if event_type in {"CODE_REFACTORING_APPLIED", "SELF_CORRECTION_TRIGGERED"}:
                plan_id = (
                    str(payload.get("plan_id") or "unknown")
                    if isinstance(payload, dict)
                    else "unknown"
                )
                self_corrected_plans.add((run_id, plan_id))
                if isinstance(payload, dict) and isinstance(payload.get("llm_usage"), dict):
                    _record_llm_telemetry(run_id, payload["llm_usage"], from_audit=True)
            elif event_type == "PLAN_FORMULATED" and isinstance(payload, dict):
                plan_id = str(payload.get("plan_id") or "")
                enrichment = payload.get("llm_enrichment")
                if (
                    isinstance(enrichment, dict)
                    and (not plan_id or plan_id not in seen_plan_enrichments)
                ):
                    _record_llm_telemetry(run_id, enrichment, from_audit=True)

    # Backlog breakdown from pending approval queue
    pending_pkg_counts: dict[str, dict[str, Any]] = {}
    pending_repo_counts: dict[str, int] = {}
    pending_ages_days: list[float] = []
    now_ts = time.time()
    for item in pending_list:
        repo = str(item.get("repo") or "workspace")
        pkg = str(item.get("target_package") or "unknown")
        pending_repo_counts[repo] = pending_repo_counts.get(repo, 0) + 1
        repo_bucket = repo_stats.setdefault(
            repo,
            {
                "repo": repo,
                "runs": 0,
                "findings": 0,
                "plans": 0,
                "verified_fixes": 0,
                "pending_approvals": 0,
                "blocked": 0,
            },
        )
        repo_bucket["pending_approvals"] += 1

        pkg_bucket = pending_pkg_counts.setdefault(
            pkg, {"package": pkg, "count": 0, "repos": set()}
        )
        pkg_bucket["count"] += 1
        pkg_bucket["repos"].add(repo)

        ts = _timestamp(item.get("created_at"))
        if ts is not None and now_ts >= ts:
            pending_ages_days.append((now_ts - ts) / 86400.0)

    plan_ecosystem_total = sum(bucket["plans"] for bucket in ecosystem_counts.values())
    ecosystem_denominator = plan_ecosystem_total
    if ecosystem_denominator == 0:
        ecosystem_denominator = sum(bucket["runs"] for bucket in ecosystem_counts.values())
    ecosystems = []
    for name, counts in sorted(
        ecosystem_counts.items(),
        key=lambda item: (item[1]["plans"], item[1]["runs"]),
        reverse=True,
    ):
        if plan_ecosystem_total and counts["plans"] == 0:
            continue
        basis = counts["plans"] if plan_ecosystem_total else counts["runs"]
        ecosystems.append(
            {
                "name": name,
                **counts,
                "percentage": _percent(basis, ecosystem_denominator) or 0.0,
            }
        )

    created_values = [
        ts for run in run_list if (ts := _timestamp(run.get("created_at"))) is not None
    ]
    recent_runs = []
    for run in run_list[:10]:
        run_id = str(run.get("run_id") or "")
        recent_runs.append(
            {
                "run_id": run_id,
                "repo_path": str(run.get("repo_path") or "workspace"),
                "terminal_status": str(run.get("terminal_status") or "unknown"),
                "created_at": run.get("created_at"),
                "trace_url": langsmith_tracer.get_run_url(run_id) if run_id else None,
            }
        )

    verified_fixes = attempted_fixes - failed_fixes
    deduped_saved = max(0, findings_total - deduped_total)

    interactive_cost = (
        float(_INTERACTIVE_SPEND["cost_usd"]) if include_interactive_spend else 0.0
    )
    interactive_tokens = (
        int(_INTERACTIVE_SPEND["total_tokens"]) if include_interactive_spend else 0
    )
    interactive_calls = (
        int(_INTERACTIVE_SPEND["calls"]) if include_interactive_spend else 0
    )
    if include_interactive_spend:
        for pm_key, bucket in _INTERACTIVE_SPEND["by_provider_model"].items():
            target = provider_model_spend.setdefault(
                pm_key,
                {
                    "provider": bucket["provider"],
                    "model": bucket["model"],
                    "calls": 0,
                    "cached_calls": 0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "cost_usd": 0.0,
                },
            )
            target["calls"] += bucket["calls"]
            target["prompt_tokens"] += bucket.get("prompt_tokens", 0)
            target["completion_tokens"] += bucket.get("completion_tokens", 0)
            target["total_tokens"] += bucket["total_tokens"]
            target["cost_usd"] = round(float(target["cost_usd"]) + bucket["cost_usd"], 6)

    combined_llm_cost = round(total_cost + interactive_cost, 6)
    combined_tokens = total_tokens_sum + interactive_tokens
    combined_calls = llm_calls_total + interactive_calls
    cost_recorded = cost_observations > 0 or (include_interactive_spend and interactive_calls > 0)

    estimated_hours_saved = round(
        verified_fixes * roi_assumptions["hours_per_verified_fix"]
        + deduped_saved * roi_assumptions["hours_per_deduped_triage"]
        + blocked_plans * roi_assumptions["hours_per_policy_block"],
        2,
    )
    estimated_gross_savings_usd = round(
        estimated_hours_saved * roi_assumptions["engineer_hourly_rate_usd"], 2
    )
    estimated_net_savings_usd = round(
        estimated_gross_savings_usd - combined_llm_cost, 2
    )
    roi_multiple = (
        round(estimated_gross_savings_usd / combined_llm_cost, 1)
        if combined_llm_cost > 0 and estimated_gross_savings_usd > 0
        else None
    )

    provider_breakdown = sorted(
        provider_model_spend.values(),
        key=lambda item: (item["cost_usd"], item["total_tokens"], item["calls"]),
        reverse=True,
    )

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "source": "persisted_run_evidence",
        "data_health": data_health
        or {
            "run_source": "persisted_run_evidence",
            "supabase_status": "unknown",
            "error": None,
        },
        "window": {
            "run_count": len(run_list),
            "oldest_created_at": min(created_values) * 1000 if created_values else None,
            "newest_created_at": max(created_values) * 1000 if created_values else None,
        },
        "kpis": {
            "autonomous_fix_rate": _percent(verified_auto_plans, attempted_auto_plans),
            "deduplication_ratio": _round_ratio(findings_total, deduped_total),
            "avg_time_to_verified_seconds": (
                round(sum(verified_durations) / len(verified_durations), 2)
                if verified_durations
                else None
            ),
            "verification_pass_rate": _percent(verified_fixes, attempted_fixes),
            "bad_fix_rate": _percent(failed_fixes, attempted_fixes),
            "policy_violations": policy_violations,
            "cost_per_finding_usd": (
                round(total_cost / findings_total, 6)
                if findings_total and cost_observations
                else None
            ),
        },
        "totals": {
            "findings": findings_total,
            "deduped_findings": deduped_total,
            "plans": plan_total,
            "attempted_fixes": attempted_fixes,
            "verified_fixes": verified_fixes,
            "attempted_auto_fixes": attempted_auto_plans,
            "verified_auto_fixes": verified_auto_plans,
        },
        "resolution_distribution": {
            "auto": auto_plans,
            "review": review_plans,
            "blocked": blocked_plans,
            "self_corrected": len(self_corrected_plans),
        },
        "spend": {
            "cost_recorded": cost_recorded,
            "total_llm_cost_usd": combined_llm_cost,
            "pipeline_llm_cost_usd": round(total_cost, 6),
            "interactive_spend_usd": round(interactive_cost, 6),
            "total_tokens": combined_tokens,
            "prompt_tokens": prompt_tokens_total
            + (int(_INTERACTIVE_SPEND["prompt_tokens"]) if include_interactive_spend else 0),
            "completion_tokens": completion_tokens_total
            + (int(_INTERACTIVE_SPEND["completion_tokens"]) if include_interactive_spend else 0),
            "llm_calls": combined_calls,
            "cached_calls": cached_llm_calls,
            "avg_cost_per_run_usd": (
                round(total_cost / len(run_list), 6)
                if run_list and cost_observations
                else None
            ),
            "avg_cost_per_verified_fix_usd": (
                round(total_cost / verified_fixes, 6)
                if verified_fixes and cost_observations
                else None
            ),
            "by_provider_model": provider_breakdown,
        },
        "roi": {
            "assumptions": roi_assumptions,
            "work_avoided": {
                "verified_fixes": verified_fixes,
                "deduped_findings_saved": deduped_saved,
                "policy_blocks": blocked_plans,
                "auto_plans_triaged": auto_plans,
            },
            "estimated_hours_saved": estimated_hours_saved,
            "estimated_gross_savings_usd": estimated_gross_savings_usd,
            "estimated_net_savings_usd": estimated_net_savings_usd,
            "roi_multiple": roi_multiple,
        },
        "backlog": {
            "pending_approvals_count": len(pending_list),
            "oldest_pending_age_days": (
                round(max(pending_ages_days), 1) if pending_ages_days else None
            ),
            "top_pending_packages": [
                {
                    "package": item["package"],
                    "count": item["count"],
                    "repos": sorted(item["repos"])[:5],
                }
                for item in sorted(
                    pending_pkg_counts.values(),
                    key=lambda x: x["count"],
                    reverse=True,
                )[:6]
            ],
            "top_pending_repos": [
                {"repo": repo, "count": count}
                for repo, count in sorted(
                    pending_repo_counts.items(),
                    key=lambda item: item[1],
                    reverse=True,
                )[:6]
            ],
        },
        "repositories": sorted(
            repo_stats.values(),
            key=lambda item: (
                item["pending_approvals"],
                item["findings"],
                item["runs"],
            ),
            reverse=True,
        )[:8],
        "top_packages": sorted(
            package_stats.values(),
            key=lambda item: item["plans"],
            reverse=True,
        )[:8],
        "ecosystems": ecosystems,
        "recent_runs": recent_runs,
        "definitions": {
            "autonomous_fix_rate": "Verified AUTO-tier patched plans divided by attempted AUTO-tier patched plans.",
            "deduplication_ratio": "Ingested findings divided by deduplicated findings.",
            "bad_fix_rate": "Patched plans in runs that failed verification divided by all patched plans.",
            "estimated_hours_saved": "Verified fixes, collapsed duplicate findings, and automatic policy blocks multiplied by configurable engineering-hour benchmarks.",
        },
    }


def get_metrics(limit: int = 500) -> dict[str, Any]:
    """Return current run metrics, executive ROI/spend, backlog, and latest eval artifact."""
    safe_limit = min(max(limit, 1), 5000)
    if hasattr(default_run_store, "get_metrics_runs"):
        runs = default_run_store.get_metrics_runs(limit=safe_limit)
    else:
        runs = default_run_store.list_runs(limit=safe_limit)
    list_info = getattr(default_run_store, "last_list_info", {}) or {}
    pending_items = _extract_pending_items()
    payload = build_metrics(
        runs,
        pending_approvals=pending_items,
        data_health={
            "run_source": list_info.get("source", "local"),
            "supabase_status": list_info.get("supabase_status", "not_configured"),
            "error": list_info.get("error"),
        },
        include_interactive_spend=True,
    )
    payload["evaluation"] = _load_latest_evaluation()
    return payload


def _executive_context_payload(metrics: dict[str, Any]) -> dict[str, Any]:
    return {
        "window": metrics.get("window"),
        "data_health": metrics.get("data_health"),
        "kpis": metrics.get("kpis"),
        "totals": metrics.get("totals"),
        "resolution_distribution": metrics.get("resolution_distribution"),
        "spend": metrics.get("spend"),
        "roi": metrics.get("roi"),
        "backlog": metrics.get("backlog"),
        "repositories": metrics.get("repositories", [])[:5],
        "top_packages": metrics.get("top_packages", [])[:5],
        "ecosystems": metrics.get("ecosystems", [])[:5],
    }


def _apply_nvidia_completion_options(client: LLMClient) -> dict[str, Any]:
    provider_name = (
        client.get_provider_name() if hasattr(client, "get_provider_name") else ""
    )
    model_name = getattr(client, "default_model", "")
    if (
        provider_name == "nvidia"
        and model_name == "nvidia/nemotron-3.5-lightning-30b-a3b"
    ):
        return {
            "chat_template_kwargs": {"enable_thinking": False},
            "stream": False,
        }
    return {}


def generate_executive_brief(
    limit: int = 500,
    *,
    force_refresh: bool = False,
    assumptions: dict[str, Any] | None = None,
    client: LLMClient | None = None,
) -> dict[str, Any]:
    """Synthesize an executive cost, ROI, and risk brief using the configured explainer LLM."""
    safe_limit = min(max(limit, 1), 5000)
    runs = default_run_store.list_runs(limit=safe_limit)
    list_info = getattr(default_run_store, "last_list_info", {}) or {}
    pending_items = _extract_pending_items()
    metrics = build_metrics(
        runs,
        pending_approvals=pending_items,
        data_health={
            "run_source": list_info.get("source", "local"),
            "supabase_status": list_info.get("supabase_status", "unknown"),
            "error": list_info.get("error"),
        },
        assumptions=assumptions,
        include_interactive_spend=True,
    )

    norm_assumptions = metrics["roi"]["assumptions"]
    cache_key = json.dumps(
        {
            "run_count": metrics["window"]["run_count"],
            "newest": metrics["window"]["newest_created_at"],
            "pending": metrics["backlog"]["pending_approvals_count"],
            "pipeline_cost": metrics["spend"]["pipeline_llm_cost_usd"],
            "verified": metrics["totals"]["verified_fixes"],
            "assumptions": norm_assumptions,
        },
        sort_keys=True,
    )
    if not force_refresh and cache_key in _BRIEF_CACHE:
        cached = dict(_BRIEF_CACHE[cache_key])
        cached["cached"] = True
        return cached

    try:
        llm = client or create_llm_client(role="explainer")
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "unavailable",
            "error": f"LLM client could not be initialized: {exc}",
            "generated_at": datetime.now(UTC).isoformat(),
        }

    guard = RedactionGuard()
    safe_context = guard.sanitize_text(
        json.dumps(_executive_context_payload(metrics), sort_keys=True, default=str)
    )
    messages: list[LLMMessage | dict[str, str]] = [
        LLMMessage(
            role="system",
            content=(
                "You are a VP of Security & FinOps advisor summarizing VulnFlow metrics for an executive. "
                "Use ONLY numbers present in the supplied JSON context; never invent savings, spend, or counts. "
                "If LLM spend is $0 or unrecorded, state that clearly. Keep each field concise and actionable."
            ),
        ),
        LLMMessage(
            role="user",
            content=(
                "Produce an executive cost, ROI, and remediation brief from this telemetry:\n\n"
                + delimit_untrusted_content(safe_context)
            ),
        ),
    ]

    try:
        options = _apply_nvidia_completion_options(llm)
        response = llm.structured_complete(
            messages=messages,
            response_schema=ExecutiveBriefOutput,
            temperature=0.1,
            max_retries=1,
            **options,
        )
        brief_obj = response.structured_data
        if not isinstance(brief_obj, ExecutiveBriefOutput):
            raise TypeError("Structured brief validation did not return ExecutiveBriefOutput")
        usage_info = _record_interactive_usage(response)
        payload = {
            "status": "ok",
            "cached": False,
            "generated_at": datetime.now(UTC).isoformat(),
            "provider": getattr(response, "provider", None) or llm.get_provider_name(),
            "model": getattr(response, "model", None) or getattr(llm, "default_model", "default"),
            "usage": usage_info,
            "brief": brief_obj.model_dump(mode="json"),
        }
        _BRIEF_CACHE.clear()
        _BRIEF_CACHE[cache_key] = dict(payload)
        return payload
    except (LLMError, TimeoutError, OSError, ValueError, TypeError) as exc:
        logger.warning("Executive brief generation failed: %s", exc)
        return {
            "status": "unavailable",
            "error": str(exc),
            "generated_at": datetime.now(UTC).isoformat(),
        }


def ask_executive_copilot(
    question: str,
    *,
    limit: int = 500,
    assumptions: dict[str, Any] | None = None,
    client: LLMClient | None = None,
) -> dict[str, Any]:
    """Answer an executive question grounded strictly in current VulnFlow metrics & backlog."""
    cleaned = (question or "").strip()
    if not cleaned:
        return {"status": "error", "error": "Question is required."}
    if len(cleaned) > 1000:
        cleaned = cleaned[:1000]

    suspicious, patterns = detect_prompt_injection(cleaned)
    if suspicious:
        return {
            "status": "blocked",
            "error": f"Question rejected by prompt safety filter ({', '.join(patterns)}).",
        }

    safe_limit = min(max(limit, 1), 5000)
    runs = default_run_store.list_runs(limit=safe_limit)
    list_info = getattr(default_run_store, "last_list_info", {}) or {}
    pending_items = _extract_pending_items()
    metrics = build_metrics(
        runs,
        pending_approvals=pending_items,
        data_health={
            "run_source": list_info.get("source", "local"),
            "supabase_status": list_info.get("supabase_status", "unknown"),
            "error": list_info.get("error"),
        },
        assumptions=assumptions,
        include_interactive_spend=True,
    )

    try:
        llm = client or create_llm_client(role="explainer")
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "unavailable",
            "error": f"LLM client could not be initialized: {exc}",
        }

    guard = RedactionGuard()
    safe_question = guard.sanitize_text(cleaned)
    safe_context = guard.sanitize_text(
        json.dumps(_executive_context_payload(metrics), sort_keys=True, default=str)
    )
    messages: list[LLMMessage | dict[str, str]] = [
        LLMMessage(
            role="system",
            content=(
                "You are VulnFlow's Executive Security & FinOps Copilot. Answer the user's question directly in "
                "3-5 concise sentences or bullet points using ONLY the provided metrics JSON. Do not invent numbers. "
                "Always cite actual dollar figures, counts, or 'not recorded' when asked about spend and savings."
            ),
        ),
        LLMMessage(
            role="user",
            content=(
                f"TELEMETRY CONTEXT:\n{delimit_untrusted_content(safe_context)}\n\n"
                f"EXECUTIVE QUESTION:\n{delimit_untrusted_content(safe_question)}"
            ),
        ),
    ]

    try:
        options = _apply_nvidia_completion_options(llm)
        response = llm.complete_with_retry(
            messages=messages,
            temperature=0.1,
            max_tokens=550,
            **options,
        )
        usage_info = _record_interactive_usage(response)
        return {
            "status": "ok",
            "answer": (response.content or "").strip(),
            "provider": getattr(response, "provider", None) or llm.get_provider_name(),
            "model": getattr(response, "model", None) or getattr(llm, "default_model", "default"),
            "usage": usage_info,
            "generated_at": datetime.now(UTC).isoformat(),
        }
    except (LLMError, TimeoutError, OSError, ValueError, TypeError) as exc:
        logger.warning("Executive copilot answer failed: %s", exc)
        return {
            "status": "unavailable",
            "error": str(exc),
        }
