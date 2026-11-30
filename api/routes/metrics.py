"""
api/routes/metrics.py
API endpoints providing aggregate remediation metrics and SLA analytics.
"""

from __future__ import annotations

import json
import math
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable

from vulnflow.observability.langsmith_tracer import langsmith_tracer
from vulnflow.store.run_store import default_run_store


def _number(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        return number if math.isfinite(number) else None
    return None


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


def build_metrics(runs: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Compute evidence-backed dashboard metrics from persisted remediation runs."""
    run_list = [run for run in runs if isinstance(run, dict)]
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
    ecosystem_counts: dict[str, dict[str, int]] = {}

    for run in run_list:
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
            elif (duration := _run_duration_seconds(snapshot)) is not None:
                verified_durations.append(duration)

        for plan in plans:
            if not isinstance(plan, dict):
                continue
            plan_total += 1
            tier = str(plan.get("risk_tier") or "unknown").lower()
            policy = plan.get("policy_result") or {}
            policy_status = str(policy.get("status") or "unknown").lower() if isinstance(policy, dict) else "unknown"
            if tier == "auto":
                auto_plans += 1
            elif tier == "review":
                review_plans += 1
            if tier == "blocked" or policy_status in {"blocked", "denied", "rejected"}:
                blocked_plans += 1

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
                cost = _number(enrichment.get("estimated_cost_usd"))
                if cost is not None:
                    total_cost += cost
                    cost_observations += 1

        run_id = str(run.get("run_id") or "unknown")
        for event in audit_events:
            if not isinstance(event, dict):
                continue
            if event.get("event_type") not in {"CODE_REFACTORING_APPLIED", "SELF_CORRECTION_TRIGGERED"}:
                continue
            payload = event.get("payload") or {}
            plan_id = str(payload.get("plan_id") or "unknown") if isinstance(payload, dict) else "unknown"
            self_corrected_plans.add((run_id, plan_id))

    plan_ecosystem_total = sum(bucket["plans"] for bucket in ecosystem_counts.values())
    ecosystem_denominator = plan_ecosystem_total
    if ecosystem_denominator == 0:
        ecosystem_denominator = sum(bucket["runs"] for bucket in ecosystem_counts.values())
    ecosystems = []
    for name, counts in sorted(
        ecosystem_counts.items(), key=lambda item: (item[1]["plans"], item[1]["runs"]), reverse=True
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
                "terminal_status": str(run.get("terminal_status") or "unknown"),
                "created_at": run.get("created_at"),
                "trace_url": langsmith_tracer.get_run_url(run_id) if run_id else None,
            }
        )

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "source": "persisted_run_evidence",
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
            "verification_pass_rate": _percent(attempted_fixes - failed_fixes, attempted_fixes),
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
            "verified_fixes": attempted_fixes - failed_fixes,
            "attempted_auto_fixes": attempted_auto_plans,
            "verified_auto_fixes": verified_auto_plans,
        },
        "resolution_distribution": {
            "auto": auto_plans,
            "review": review_plans,
            "blocked": blocked_plans,
            "self_corrected": len(self_corrected_plans),
        },
        "ecosystems": ecosystems,
        "recent_runs": recent_runs,
        "definitions": {
            "autonomous_fix_rate": "Verified AUTO-tier patched plans divided by attempted AUTO-tier patched plans.",
            "deduplication_ratio": "Ingested findings divided by deduplicated findings.",
            "bad_fix_rate": "Patched plans in runs that failed verification divided by all patched plans.",
        },
    }


def get_metrics(limit: int = 500) -> dict[str, Any]:
    """Return current run metrics plus the latest real evaluation artifact, if generated."""
    safe_limit = min(max(limit, 1), 5000)
    payload = build_metrics(default_run_store.list_runs(limit=safe_limit))
    payload["evaluation"] = _load_latest_evaluation()
    return payload
