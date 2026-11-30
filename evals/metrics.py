"""
evals/metrics.py
Calculates scenario pass rates and F35 evaluation metrics:
auto-fix rate, dedupe ratio, time to verified fix, policy violations, bad-fix rate, and cost per finding.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional


@dataclass
class ScenarioEvalResult:
    """Structured outcome of running one evaluation scenario."""

    id: str
    name: str
    ecosystem: str
    mode: str
    passed: bool
    duration_seconds: float
    findings_raw: int = 0
    findings_deduped: int = 0
    plans_count: int = 0
    auto_attempted: int = 0
    auto_verified: int = 0
    fixes_attempted: int = 0
    fixes_verified: int = 0
    bad_fixes: int = 0
    policy_violations: int = 0
    estimated_cost_usd: float = 0.0
    terminal_status: str = ""
    exit_code: int = 0
    details: str = ""
    checks: Dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_eval_metrics(results: Iterable[ScenarioEvalResult]) -> Dict[str, Any]:
    """Aggregate F35 evaluation metrics across all executed scenarios."""
    items: List[ScenarioEvalResult] = list(results)
    total_scenarios = len(items)
    passed_scenarios = sum(1 for item in items if item.passed)

    total_raw = sum(item.findings_raw for item in items)
    total_deduped = sum(item.findings_deduped for item in items)
    auto_attempted = sum(item.auto_attempted for item in items)
    auto_verified = sum(item.auto_verified for item in items)
    fixes_attempted = sum(item.fixes_attempted for item in items)
    bad_fixes = sum(item.bad_fixes for item in items)
    policy_violations = sum(item.policy_violations for item in items)
    total_cost = round(sum(item.estimated_cost_usd for item in items), 6)

    verified_durations = [
        item.duration_seconds for item in items if item.fixes_verified > 0
    ]
    avg_time_to_verified: Optional[float] = (
        round(sum(verified_durations) / len(verified_durations), 3)
        if verified_durations
        else None
    )

    auto_fix_rate: Optional[float] = (
        round((auto_verified / auto_attempted) * 100.0, 1)
        if auto_attempted > 0
        else None
    )
    dedupe_ratio: Optional[float] = (
        round(total_raw / total_deduped, 2) if total_deduped > 0 else None
    )
    bad_fix_rate: Optional[float] = (
        round((bad_fixes / fixes_attempted) * 100.0, 1)
        if fixes_attempted > 0
        else 0.0
    )
    cost_per_finding: Optional[float] = (
        round(total_cost / total_raw, 6) if total_raw > 0 else 0.0
    )
    pass_rate: float = (
        round((passed_scenarios / total_scenarios) * 100.0, 1)
        if total_scenarios > 0
        else 0.0
    )

    return {
        "total_scenarios": total_scenarios,
        "passed_scenarios": passed_scenarios,
        "failed_scenarios": total_scenarios - passed_scenarios,
        "pass_rate": pass_rate,
        "metrics": {
            "auto_fix_rate": auto_fix_rate,
            "dedupe_ratio": dedupe_ratio,
            "avg_time_to_verified_seconds": avg_time_to_verified,
            "policy_violations": policy_violations,
            "bad_fix_rate": bad_fix_rate,
            "cost_per_finding_usd": cost_per_finding,
        },
        "totals": {
            "findings_raw": total_raw,
            "findings_deduped": total_deduped,
            "plans": sum(item.plans_count for item in items),
            "auto_attempted": auto_attempted,
            "auto_verified": auto_verified,
            "fixes_attempted": fixes_attempted,
            "fixes_verified": sum(item.fixes_verified for item in items),
            "bad_fixes": bad_fixes,
            "total_cost_usd": total_cost,
        },
    }
