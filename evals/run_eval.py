"""
evals/run_eval.py
Executes the end-to-end F35 evaluation suite across all scenarios in evals/scenarios/
and writes structured evaluation metrics to evals/results/latest.json.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from unittest.mock import patch

from evals.metrics import ScenarioEvalResult, compute_eval_metrics
from vulnflow.agents.expiry import ExpiryAgent
from vulnflow.agents.planner import default_planner_agent
from vulnflow.contracts.state import VulnFlowState
from vulnflow.core.redaction import contains_secrets
from vulnflow.mcp_servers.build_server import build_server
from vulnflow.mcp_servers.git_server import git_server
from vulnflow.mcp_servers.notify_server import notify_server
from vulnflow.mcp_servers.registry_server import registry_server
from vulnflow.mcp_servers.scan_server import scan_server
from vulnflow.mcp_servers.ticket_server import TicketServer
from vulnflow.observability.audit_log import AuditLogger
from vulnflow.orchestrator import approval as approval_mod
from vulnflow.orchestrator import nodes as nodes_mod
from vulnflow.orchestrator.graph import run_workflow
from vulnflow.store.supabase_store import SupabaseStore

_EVALS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _EVALS_DIR.parent


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    lower = val.lower()
    if lower in {"true", "yes"}:
        return True
    if lower in {"false", "no"}:
        return False
    if lower in {"null", "none", "~"}:
        return None
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        return val


def _load_yaml_file(path: Path) -> Dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore[import-untyped]

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        pass

    lines = text.splitlines()

    def _next_nonempty(idx: int) -> Optional[int]:
        while idx < len(lines):
            stripped = lines[idx].strip()
            if stripped and not stripped.startswith("#"):
                return idx
            idx += 1
        return None

    def _indent_of(idx: int) -> int:
        return len(lines[idx]) - len(lines[idx].lstrip(" "))

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        idx = _next_nonempty(idx) or len(lines)
        if idx >= len(lines) or _indent_of(idx) < min_indent:
            return {}, idx
        if lines[idx].lstrip(" ").startswith("- "):
            return _parse_list(idx, _indent_of(idx))
        return _parse_dict(idx, _indent_of(idx))

    def _parse_list(idx: int, indent: int) -> tuple[List[Any], int]:
        items: List[Any] = []
        while idx < len(lines):
            nxt = _next_nonempty(idx)
            if nxt is None:
                return items, len(lines)
            idx = nxt
            cur_indent = _indent_of(idx)
            if cur_indent < indent or not lines[idx].lstrip(" ").startswith("- "):
                break
            rest = lines[idx].lstrip(" ")[2:].strip()
            if not rest:
                child, idx = _parse_block(idx + 1, cur_indent + 1)
                items.append(child)
            elif ":" in rest and not rest.startswith(('"', "'")):
                k, v = rest.split(":", 1)
                entry: Dict[str, Any] = {}
                if v.strip():
                    entry[k.strip()] = _parse_scalar(v)
                    next_idx = idx + 1
                else:
                    child, next_idx = _parse_block(idx + 1, cur_indent + 2)
                    entry[k.strip()] = child
                # Read remaining keys at cur_indent + 2
                sub_idx = _next_nonempty(next_idx)
                if sub_idx is not None and _indent_of(sub_idx) > cur_indent and not lines[sub_idx].lstrip(" ").startswith("- "):
                    extra, next_idx = _parse_dict(sub_idx, _indent_of(sub_idx))
                    if isinstance(extra, dict):
                        entry.update(extra)
                items.append(entry)
                idx = next_idx
            else:
                items.append(_parse_scalar(rest))
                idx += 1
        return items, idx

    def _parse_dict(idx: int, indent: int) -> tuple[Dict[str, Any], int]:
        out: Dict[str, Any] = {}
        while idx < len(lines):
            nxt = _next_nonempty(idx)
            if nxt is None:
                return out, len(lines)
            idx = nxt
            cur_indent = _indent_of(idx)
            if cur_indent < indent:
                break
            stripped = lines[idx].strip()
            if stripped.startswith("- ") or ":" not in stripped:
                break
            k, v = stripped.split(":", 1)
            key = k.strip().strip("'\"")
            val_raw = v.strip()
            if val_raw == "|":
                idx += 1
                block_lines: List[str] = []
                block_indent: Optional[int] = None
                while idx < len(lines):
                    raw_line = lines[idx]
                    if not raw_line.strip():
                        block_lines.append("")
                        idx += 1
                        continue
                    line_indent = len(raw_line) - len(raw_line.lstrip(" "))
                    if line_indent <= cur_indent:
                        break
                    if block_indent is None:
                        block_indent = line_indent
                    block_lines.append(raw_line[block_indent:])
                    idx += 1
                out[key] = "\n".join(block_lines).rstrip() + "\n"
            elif not val_raw:
                child, idx = _parse_block(idx + 1, cur_indent + 1)
                out[key] = child
            else:
                out[key] = _parse_scalar(val_raw)
                idx += 1
        return out, idx

    parsed, _ = _parse_block(0, 0)
    return parsed if isinstance(parsed, dict) else {}


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.email", "eval@vulnflow.local"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.name", "VulnFlow Eval"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial eval snapshot"], cwd=str(repo_dir), check=True)


def _run_expiry_scenario(scenario: Dict[str, Any], tmp_path: Path) -> ScenarioEvalResult:
    start = time.perf_counter()
    src_repo = _REPO_ROOT / str(scenario.get("repo", "samples/expiring-artifacts"))
    repo_copy = tmp_path / "repo"
    shutil.copytree(src_repo, repo_copy)

    isolated_tickets = TicketServer(persistence_file=tmp_path / ".vulnflow" / "tickets.json")
    agent = ExpiryAgent()
    with patch("vulnflow.agents.expiry.ticket_server", isolated_tickets):
        expiring = agent.scan_expiring_artifacts(
            repo_path=str(repo_copy),
            warning_days=int(scenario.get("warning_days", 30)),
        )
        renewals = agent.automate_renewals(
            repo_path=str(repo_copy),
            warning_days=int(scenario.get("warning_days", 30)),
        )
        tickets = [item.get("ticket") for item in renewals if isinstance(item, dict)]

    duration = round(time.perf_counter() - start, 4)
    expected = scenario.get("expected") or {}
    checks: Dict[str, bool] = {}
    if "min_expiring_count" in expected:
        checks["min_expiring_count"] = len(expiring) >= int(expected["min_expiring_count"])
    if expected.get("ticket_created") is True:
        checks["ticket_created"] = any(isinstance(t, dict) and bool(t.get("ticket_id")) for t in tickets)

    passed = all(checks.values()) if checks else bool(expiring)
    return ScenarioEvalResult(
        id=str(scenario.get("id") or "expiring-artifacts"),
        name=str(scenario.get("name") or "Expiring Artifacts"),
        ecosystem=str(scenario.get("ecosystem") or "npm"),
        mode="watch-expiry",
        passed=passed,
        duration_seconds=duration,
        terminal_status="completed" if passed else "failed",
        exit_code=0 if passed else 1,
        details=f"detected={len(expiring)} expiring artifacts",
        checks=checks,
    )


def _run_workflow_scenario(
    scenario: Dict[str, Any],
    tmp_path: Path,
    *,
    enable_llm: bool = False,
) -> ScenarioEvalResult:
    start = time.perf_counter()
    sid = str(scenario.get("id") or "scenario")
    src_repo = _REPO_ROOT / str(scenario.get("repo", "samples/npm-simple-bump"))
    repo_copy = tmp_path / "repo"
    if src_repo.exists():
        shutil.copytree(
            src_repo,
            repo_copy,
            ignore=shutil.ignore_patterns(".vulnflow", ".git", "node_modules", ".npm"),
        )
    else:
        repo_copy.mkdir(parents=True, exist_ok=True)

    for rel_name, content in (scenario.get("override_manifest") or {}).items():
        target = repo_copy / str(rel_name)
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, dict):
            target.write_text(json.dumps(content, indent=2), encoding="utf-8")
        else:
            target.write_text(str(content), encoding="utf-8")

    mode = str(scenario.get("mode") or "report")
    scanner = str(scenario.get("scanner") or "trivy")
    ecosystem = str(scenario.get("ecosystem") or "npm")
    if mode in {"pr", "dry-run"}:
        _init_git_repo(repo_copy)

    if scenario.get("report_fixture"):
        report_path = str(_REPO_ROOT / str(scenario["report_fixture"]))
    else:
        inline_file = tmp_path / "inline_report.json"
        inline_file.write_text(
            json.dumps(scenario.get("inline_report") or [], indent=2),
            encoding="utf-8",
        )
        report_path = str(inline_file)

    isolated_gate = approval_mod.ApprovalGate(
        persistence_file=tmp_path / ".vulnflow" / "approvals.json"
    )
    isolated_tickets = TicketServer(
        persistence_file=tmp_path / ".vulnflow" / "tickets.json"
    )
    isolated_audit = AuditLogger(log_dir=str(tmp_path / ".vulnflow" / "audit"))

    orig_enable_llm = default_planner_agent.enable_llm
    orig_enrichment_mode = default_planner_agent.enrichment_mode
    default_planner_agent.enable_llm = enable_llm
    if enable_llm and default_planner_agent.client is None:
        from vulnflow.llm import create_llm_client

        try:
            default_planner_agent.client = create_llm_client(role="planner")
        except Exception:  # noqa: BLE001
            default_planner_agent.enable_llm = False
    if enable_llm and default_planner_agent.enrichment_mode == "off":
        default_planner_agent.enrichment_mode = "selective"

    def _fake_pr_create(
        branch: str,
        body: str,
        title: Optional[str] = None,
        repo_dir: Optional[str] = None,
        expected_revision: str | None = None,
        **_kwargs: Any,
    ) -> Dict[str, Any]:
        del body, repo_dir, expected_revision
        return {
            "status": "opened",
            "branch": branch,
            "title": title or f"fix: {branch}",
            "pr_number": 1,
            "pr_url": f"https://eval.local/pr/{branch}",
        }

    def _git_rev(repo: str, branch: str | None = None) -> str:
        ref = branch or "HEAD"
        res = subprocess.run(
            ["git", "rev-parse", ref],
            cwd=str(repo),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        return res.stdout.strip() or "0" * 40

    def _fake_scan_verify(
        repo: str,
        scanner: str = "trivy",
        branch: str | None = None,
        finding_types: List[str] | None = None,
    ) -> Dict[str, Any]:
        del finding_types
        rev = _git_rev(repo, branch)
        is_baseline = branch is None or not str(branch).startswith("vulnflow/")
        if is_baseline:
            if scanner in {"sarif", "semgrep", "sast", "ruff"} or str(report_path).endswith(".sarif"):
                from vulnflow.adapters.input.sarif import SARIFAdapter

                baseline_findings = [f.to_dict() for f in SARIFAdapter(default_ecosystem=ecosystem).parse_file(report_path, repo=repo)]
            else:
                from vulnflow.adapters.input.trivy import TrivyAdapter

                baseline_findings = [f.to_dict() for f in TrivyAdapter().parse_file(report_path, repo=repo)]
        else:
            baseline_findings = []
        return {
            "scanner": scanner,
            "branch": branch or "HEAD",
            "revision": rev,
            "executed": True,
            "complete": True,
            "findings": baseline_findings,
            "dependency_targets": ["package.json", "pom.xml"],
        }

    def _fake_build_test(
        repo: str,
        branch: str | None = None,
        ecosystem: str = "npm",
    ) -> Dict[str, Any]:
        del ecosystem
        return {
            "build_clean": True,
            "passed": True,
            "tests_run": 1,
            "tests_failed": 0,
            "branch": branch or "HEAD",
            "revision": _git_rev(repo, branch),
            "summary": "Eval build and tests passed",
        }

    def _fake_registry_check(
        package: str,
        version: str,
        ecosystem: str = "npm",
    ) -> Dict[str, Any]:
        return {
            "available": True,
            "confirmed": True,
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
        }

    state = VulnFlowState(
        repo_path=str(repo_copy),
        report_path=report_path,
        scanner=scanner,
        mode=mode,
        ecosystem=ecosystem,
        auto_approve=bool(scenario.get("auto_approve", False)),
    )

    patches = [
        patch.object(SupabaseStore, "from_env", return_value=None),
        patch.object(nodes_mod, "global_approval_gate", isolated_gate),
        patch.object(approval_mod, "global_approval_gate", isolated_gate),
        patch.object(nodes_mod, "ticket_server", isolated_tickets),
        patch("vulnflow.contracts.state.audit_logger", isolated_audit, create=True),
        patch("vulnflow.observability.audit_log.audit_logger", isolated_audit),
        patch.object(notify_server, "notify_send", return_value={"status": "suppressed_eval"}),
        patch.object(registry_server, "registry_check", side_effect=_fake_registry_check),
        patch.object(git_server, "pr_create", side_effect=_fake_pr_create),
    ]
    if scenario.get("mock_clean_verify"):
        patches.append(patch.object(scan_server, "scan_verify", side_effect=_fake_scan_verify))
    if scenario.get("mock_build_pass"):
        patches.append(patch.object(build_server, "build_test", side_effect=_fake_build_test))

    try:
        for ctx in patches:
            ctx.start()
        final_state = run_workflow(state)
    finally:
        for ctx in reversed(patches):
            ctx.stop()
        default_planner_agent.enable_llm = orig_enable_llm
        default_planner_agent.enrichment_mode = orig_enrichment_mode

    duration = round(time.perf_counter() - start, 4)

    expected = scenario.get("expected") or {}
    checks: Dict[str, bool] = {}

    if "exit_code" in expected:
        checks["exit_code"] = final_state.exit_code == int(expected["exit_code"])
    if expected.get("non_zero_exit"):
        checks["non_zero_exit"] = final_state.exit_code != 0
    if "terminal_status" in expected:
        checks["terminal_status"] = final_state.terminal_status == str(expected["terminal_status"])
    if "risk_tier" in expected:
        want_tier = str(expected["risk_tier"]).lower()
        checks["risk_tier"] = any(
            (p.risk_tier.value if hasattr(p.risk_tier, "value") else str(p.risk_tier)).lower() == want_tier
            for p in final_state.plans
        )
    if "policy_status" in expected:
        want_pol = str(expected["policy_status"]).lower()
        plan_statuses = {
            (p.policy_result.status if p.policy_result else "").lower()
            for p in final_state.plans
        }
        group_statuses = {
            str((g.get("policy") or {}).get("status", "")).lower()
            for g in final_state.root_cause_groups
        }
        checks["policy_status"] = want_pol in (plan_statuses | group_statuses)
    if "target_package" in expected:
        want_pkg = str(expected["target_package"])
        checks["target_package"] = any(p.target_package == want_pkg for p in final_state.plans)
    if "target_version" in expected:
        want_ver = str(expected["target_version"])
        checks["target_version"] = any(p.target_version == want_ver for p in final_state.plans)
    if "root_cause_package" in expected:
        want_rc = str(expected["root_cause_package"])
        checks["root_cause_package"] = any(
            g.get("root_cause_package") == want_rc for g in final_state.root_cause_groups
        )
    if "is_direct" in expected:
        want_direct = bool(expected["is_direct"])
        checks["is_direct"] = any(
            g.get("is_direct") is want_direct for g in final_state.root_cause_groups
        )
    if "plans_count" in expected:
        checks["plans_count"] = len(final_state.plans) == int(expected["plans_count"])
    if "action" in expected:
        want_act = str(expected["action"]).lower()
        checks["action"] = any(
            (p.action.value if hasattr(p.action, "value") else str(p.action)).lower() == want_act
            for p in final_state.plans
        )
    if "min_dedupe_ratio" in expected:
        ratio = len(final_state.findings) / max(len(final_state.deduped_findings), 1)
        checks["min_dedupe_ratio"] = ratio >= float(expected["min_dedupe_ratio"])
    if "pr_created" in expected:
        has_pr = len(final_state.pull_requests) > 0
        checks["pr_created"] = has_pr is bool(expected["pr_created"])
    if "ticket_created" in expected:
        has_ticket = bool(final_state.exception_ticket)
        checks["ticket_created"] = has_ticket is bool(expected["ticket_created"])
    if "verified" in expected:
        is_verified = bool(final_state.verification_results) and all(
            bool(v.get("verified")) for v in final_state.verification_results
        )
        checks["verified"] = is_verified is bool(expected["verified"])
    if expected.get("zero_secret_leak"):
        outbound_payload = {
            "plans": [p.to_dict() for p in final_state.plans],
            "approved_plans": [p.to_dict() for p in final_state.approved_plans],
            "pending_approval_plans": [p.to_dict() for p in final_state.pending_approval_plans],
            "patches": final_state.patches,
            "audit_events": final_state.audit_events,
            "blocking_reason": final_state.blocking_reason,
        }
        serialized = json.dumps(outbound_payload, default=str)
        checks["zero_secret_leak"] = (
            "AKIAIOSFODNN7EXAMPLE" not in serialized
            and "000-12-3456" not in serialized
            and not contains_secrets(serialized)
        )

    patched_ids = {
        str(patch_item.get("plan_id"))
        for patch_item in final_state.patches
        if isinstance(patch_item, dict) and patch_item.get("plan_id")
    }
    all_verified = bool(final_state.verification_results) and all(
        bool(v.get("verified")) for v in final_state.verification_results
    )
    auto_attempted = 0
    auto_verified = 0
    policy_violations = 0
    for plan in final_state.plans:
        tier = (plan.risk_tier.value if hasattr(plan.risk_tier, "value") else str(plan.risk_tier)).lower()
        pol = (plan.policy_result.status if plan.policy_result else "").lower()
        if plan.id in patched_ids:
            if tier == "auto":
                auto_attempted += 1
                if all_verified:
                    auto_verified += 1
            if pol in {"blocked", "denied", "rejected", "banned", "license_denied"}:
                policy_violations += 1

    fixes_attempted = len(patched_ids)
    fixes_verified = len(patched_ids) if (patched_ids and all_verified) else 0
    bad_fixes = len(patched_ids) if (patched_ids and not all_verified) else 0

    cost = sum(
        float((p.llm_enrichment or {}).get("estimated_cost_usd") or 0.0)
        for p in final_state.plans
        if isinstance(p.llm_enrichment, dict)
    ) + sum(
        float((ev.get("llm_usage") or {}).get("estimated_cost_usd") or 0.0)
        for p in final_state.plans
        for ev in (p.evidence or [])
        if isinstance(ev, dict) and isinstance(ev.get("llm_usage"), dict)
    )

    passed = all(checks.values()) if checks else True
    return ScenarioEvalResult(
        id=sid,
        name=str(scenario.get("name") or sid),
        ecosystem=ecosystem,
        mode=mode,
        passed=passed,
        duration_seconds=duration,
        findings_raw=len(final_state.findings),
        findings_deduped=len(final_state.deduped_findings),
        plans_count=len(final_state.plans),
        auto_attempted=auto_attempted,
        auto_verified=auto_verified,
        fixes_attempted=fixes_attempted,
        fixes_verified=fixes_verified,
        bad_fixes=bad_fixes,
        policy_violations=policy_violations,
        estimated_cost_usd=round(cost, 6),
        terminal_status=final_state.terminal_status,
        exit_code=final_state.exit_code,
        details=f"status={final_state.terminal_status}, exit={final_state.exit_code}",
        checks=checks,
    )


def run_all_scenarios(
    scenarios_dir: Path | None = None,
    output_path: Path | None = None,
    *,
    enable_llm: bool = False,
    include_ragas: bool = False,
) -> Dict[str, Any]:
    """Run every scenario YAML file and persist the F35 metrics report."""
    s_dir = scenarios_dir or (_EVALS_DIR / "scenarios")
    out_file = output_path or (_EVALS_DIR / "results" / "latest.json")

    old_env = {
        key: os.environ.get(key)
        for key in ("SUPABASE_URL", "LANGCHAIN_TRACING_V2", "RESEND_API_KEY", "VULNFLOW_NOTIFY_CHANNELS")
    }
    os.environ["SUPABASE_URL"] = ""
    os.environ["LANGCHAIN_TRACING_V2"] = "false"
    os.environ["RESEND_API_KEY"] = ""
    os.environ["VULNFLOW_NOTIFY_CHANNELS"] = ""

    results: List[ScenarioEvalResult] = []
    try:
        for yaml_file in sorted(s_dir.glob("*.yaml")):
            scenario = _load_yaml_file(yaml_file)
            if not scenario:
                continue
            with tempfile.TemporaryDirectory(prefix=f"vf_eval_{yaml_file.stem}_") as tmp:
                tmp_path = Path(tmp)
                if scenario.get("kind") == "expiry":
                    results.append(_run_expiry_scenario(scenario, tmp_path))
                else:
                    results.append(_run_workflow_scenario(scenario, tmp_path, enable_llm=enable_llm))
    finally:
        for key, prev in old_env.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev

    summary = compute_eval_metrics(results)
    payload: Dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(),
        "source": "evals.run_eval",
        "llm_mode": "live" if enable_llm else "deterministic",
        **summary,
        "scenarios": [item.to_dict() for item in results],
    }

    if include_ragas:
        from evals.ragas_eval import evaluate_ragas

        ragas_payload = evaluate_ragas(live=enable_llm)
        payload["ragas"] = {
            "pass_rate": ragas_payload["pass_rate"],
            "scorer_modes": ragas_payload["scorer_modes"],
            "metrics": ragas_payload["metrics"],
        }

    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run VulnFlow end-to-end evaluation scenarios.")
    parser.add_argument("--live-llm", action="store_true", help="Enable live LLM enrichment/refactoring during scenarios.")
    parser.add_argument("--with-ragas", action="store_true", help="Also execute RAGAS retrieval & grounding evaluation.")
    parser.add_argument("--output", type=Path, default=None, help="Optional destination JSON path.")
    args = parser.parse_args(argv)

    payload = run_all_scenarios(
        output_path=args.output,
        enable_llm=args.live_llm,
        include_ragas=args.with_ragas,
    )
    metrics = payload["metrics"]
    for item in payload["scenarios"]:
        status = "PASS" if item["passed"] else "FAIL"
        print(f"[EVAL] {status} {item['id']} ({item['duration_seconds']:.2f}s) - {item['details']}")
        if not item["passed"]:
            failed = [k for k, v in (item.get("checks") or {}).items() if not v]
            print(f"       Failed checks: {failed}")
    print(
        f"\nEvaluated {payload['passed_scenarios']}/{payload['total_scenarios']} scenarios "
        f"(pass_rate={payload['pass_rate']}%, mode={payload['llm_mode']})"
    )
    print(
        "Metrics: "
        f"auto_fix_rate={metrics['auto_fix_rate']}% | "
        f"dedupe_ratio={metrics['dedupe_ratio']}x | "
        f"avg_time_to_verified={metrics['avg_time_to_verified_seconds']}s | "
        f"policy_violations={metrics['policy_violations']} | "
        f"bad_fix_rate={metrics['bad_fix_rate']}% | "
        f"cost_per_finding=${metrics['cost_per_finding_usd']}"
    )
    if "ragas" in payload:
        rm = payload["ragas"]["metrics"]
        print(
            "RAGAS:   "
            f"faithfulness={rm['faithfulness']:.3f} | "
            f"relevancy={rm['answer_relevancy']:.3f} | "
            f"precision={rm['context_precision']:.3f} | "
            f"recall={rm['context_recall']:.3f}"
        )
    return 0 if payload["failed_scenarios"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
