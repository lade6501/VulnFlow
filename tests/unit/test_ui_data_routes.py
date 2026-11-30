"""
tests/unit/test_ui_data_routes.py
Validates evidence-backed metrics, Supabase-backed runs/reports, approval queue behavior, and F35 evals.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from api.routes import approvals
from api.routes.metrics import build_metrics
from api.routes.runs import get_run_report
from vulnflow.contracts.state import VulnFlowState
from vulnflow.store.run_store import RunStore
from vulnflow.store.supabase_store import SupabaseConfig, SupabaseStore, SupabaseStoreError


def _run(*, verified: bool = True, policy_status: str = "approved") -> dict[str, Any]:
    return {
        "run_id": "RUN-ui-data",
        "terminal_status": "verified" if verified else "failed_verification",
        "created_at": 5_000,
        "evidence_snapshot": {
            "repo_path": ".",
            "ecosystem": "npm",
            "findings": [{"id": "FND-1"}, {"id": "FND-2"}],
            "deduped_findings": [{"id": "FND-1"}],
            "plans": [
                {
                    "id": "PLAN-1",
                    "risk_tier": "auto",
                    "policy_result": {"status": policy_status},
                }
            ],
            "patches": [{"plan_id": "PLAN-1", "branch": "fix/one"}],
            "verification_results": [{"branch": "fix/one", "verified": verified}],
            "audit_events": [
                {"timestamp": 1.0, "event_type": "RUN_STARTED"},
                {"timestamp": 5.0, "event_type": "VERIFICATION_COMPLETED"},
            ],
        },
    }


def test_metrics_are_derived_from_run_evidence() -> None:
    payload = build_metrics([_run()])

    assert payload["source"] == "persisted_run_evidence"
    assert payload["kpis"]["autonomous_fix_rate"] == 100.0
    assert payload["kpis"]["deduplication_ratio"] == 2.0
    assert payload["kpis"]["avg_time_to_verified_seconds"] == 4.0
    assert payload["kpis"]["bad_fix_rate"] == 0.0
    assert payload["totals"]["verified_auto_fixes"] == 1
    assert payload["ecosystems"] == [
        {"name": "npm", "runs": 1, "plans": 1, "percentage": 100.0}
    ]


def test_metrics_count_failed_and_policy_violating_patches() -> None:
    payload = build_metrics([_run(verified=False, policy_status="denied")])

    assert payload["kpis"]["autonomous_fix_rate"] == 0.0
    assert payload["kpis"]["verification_pass_rate"] == 0.0
    assert payload["kpis"]["bad_fix_rate"] == 100.0
    assert payload["kpis"]["policy_violations"] == 1


def test_supabase_list_and_get_run_normalizes_checkpoint_and_reconstructs_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = SupabaseStore(SupabaseConfig("https://example.invalid", "sb_secret_test", "ci-owner"))
    sample_row = {
        "external_run_id": "RUN-e9432ef68a52",
        "status": "pending_approval",
        "created_at": "2026-11-30T07:00:00Z",
        "updated_at": "2026-11-30T07:05:00Z",
        "vulnflow_repositories": {
            "repository_key": "vishal-lade/test-vulnflow-repo",
            "vulnflow_organizations": {"slug": "ci-owner"},
        },
        "vulnflow_workflow_checkpoints": {
            "current_node": "approve",
            "status": "pending_approval",
            "updated_at": "2026-11-30T07:05:00Z",
            "state": {
                "run_id": "RUN-e9432ef68a52",
                "repo_path": "/home/runner/work/test-vulnflow-repo/test-vulnflow-repo",
                "scanner": "trivy",
                "mode": "pr",
                "ecosystem": "npm",
                "terminal_status": "pending_approval",
                "exit_code": 10,
                "blocking_reason": "1 plan awaiting review",
                "findings": [
                    {
                        "id": "FND-1",
                        "type": "vuln",
                        "scanner": "trivy",
                        "repo": "vishal-lade/test-vulnflow-repo",
                        "package": "npm:lodash",
                        "version": "4.17.15",
                        "cve": ["CVE-2020-8203"],
                        "severity": "high",
                        "location": {"file_path": "package.json"},
                        "fix_versions": ["4.17.21"],
                    }
                ],
                "deduped_findings": [
                    {
                        "id": "FND-1",
                        "type": "vuln",
                        "scanner": "trivy",
                        "repo": "vishal-lade/test-vulnflow-repo",
                        "package": "npm:lodash",
                        "version": "4.17.15",
                        "cve": ["CVE-2020-8203"],
                        "severity": "high",
                        "location": {"file_path": "package.json"},
                        "fix_versions": ["4.17.21"],
                    }
                ],
                "plans": [
                    {
                        "id": "PLAN-1",
                        "finding_ids": ["FND-1"],
                        "root_cause_id": "PKG-npm:lodash",
                        "target_package": "npm:lodash",
                        "target_version": "4.17.21",
                        "action": "bump",
                        "risk_tier": "review",
                        "requires_approval": True,
                        "rationale": "Upgrade lodash to 4.17.21",
                    }
                ],
                "pending_approval_plans": [{"id": "PLAN-1", "root_cause_id": "PKG-npm:lodash"}],
            },
        },
        "vulnflow_plan_occurrences": [
            {
                "external_plan_id": "PLAN-1",
                "plan_key": "pk-1",
                "lifecycle_status": "proposed",
                "plan_snapshot": {"id": "PLAN-1", "target_package": "npm:lodash"},
            }
        ],
    }

    monkeypatch.setattr(store, "_request", lambda *_args, **_kwargs: [sample_row])
    monkeypatch.setattr(SupabaseStore, "from_env", classmethod(lambda cls: store))

    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    (runs_dir / "RUN-local-only.json").write_text(json.dumps({"run_id": "RUN-local-only"}), encoding="utf-8")

    run_store = RunStore(base_dir=str(runs_dir))
    saved_state = VulnFlowState(run_id="RUN-saved", repo_path="vishal-lade/test-vulnflow-repo", terminal_status="completed")
    saved_calls: list[str] = []
    monkeypatch.setattr(store, "save_checkpoint", lambda st: saved_calls.append(st.run_id))

    run_store.save_run(saved_state)
    assert saved_calls == ["RUN-saved"]
    assert not (runs_dir / "RUN-saved.json").exists()

    listed = run_store.list_runs(limit=20)
    assert [r["run_id"] for r in listed] == ["RUN-e9432ef68a52"]
    assert listed[0]["repo_path"] == "vishal-lade/test-vulnflow-repo"
    assert listed[0]["pending_count"] == 1

    monkeypatch.setattr("api.routes.runs.default_run_store", run_store)
    markdown = get_run_report("RUN-e9432ef68a52")
    assert markdown is not None
    assert "RUN\\-e9432ef68a52" in markdown or "RUN-e9432ef68a52" in markdown
    assert "lodash" in markdown


def test_approval_queue_recovers_persisted_pending_plan_offline() -> None:
    run = {
        "run_id": "RUN-pending-ui",
        "terminal_status": "pending_approval",
        "created_at": 5_000,
        "evidence_snapshot": {
            "repo_path": ".",
            "findings": [{"id": "FND-1", "version": "1.0.0"}],
            "plans": [
                {
                    "id": "PLAN-review",
                    "finding_ids": ["FND-1"],
                    "target_package": "npm:example",
                    "target_version": "2.0.0",
                    "action": "bump",
                    "risk_tier": "review",
                    "policy_result": {"reason": "Major upgrade"},
                    "rationale": "Upgrade removes the vulnerable release.",
                }
            ],
            "pending_approval_plans": [{"id": "PLAN-review"}],
            "patches": [],
        },
    }
    items = approvals._pending_from_saved_runs([run])

    assert len(items) == 1
    assert items[0].id == "PLAN-review"
    assert items[0].current_version == "1.0.0"
    assert items[0].proposed_version == "2.0.0"
    assert items[0].diff == ""


def test_newer_completed_run_prevents_stale_pending_plan() -> None:
    completed = _run()
    completed["evidence_snapshot"]["repo_path"] = "."
    completed["evidence_snapshot"]["plans"][0]["id"] = "PLAN-review"
    pending = {
        **completed,
        "run_id": "RUN-older-pending",
        "terminal_status": "pending_approval",
        "evidence_snapshot": {
            **completed["evidence_snapshot"],
            "pending_approval_plans": [{"id": "PLAN-review"}],
        },
    }
    assert approvals._pending_from_saved_runs([completed, pending]) == []


@pytest.mark.parametrize("remote_fails", [False, True])
def test_queue_uses_supabase_only_when_configured(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, remote_fails: bool,
) -> None:
    launcher = tmp_path / "launcher"
    launcher.mkdir()
    repo = tmp_path / "repo"
    state_dir = repo / ".vulnflow"
    state_dir.mkdir(parents=True)
    (state_dir / "pending_state.json").write_text(
        json.dumps({
            "repo_path": str(repo),
            "pending_approval_plans": [{"id": "PLAN-local-only", "target_package": "example"}],
        }),
        encoding="utf-8",
    )
    monkeypatch.chdir(launcher)
    monkeypatch.setenv("VULNFLOW_ALLOWED_REPO_ROOTS", str(repo))
    monkeypatch.setattr(approvals.default_run_store, "list_runs", lambda limit: [
        {"terminal_status": "pending_approval", "repo_path": "vishal-lade/test-vulnflow-repo"},
    ])
    store = SupabaseStore(SupabaseConfig("https://example.invalid", "test", "ci-owner"))
    monkeypatch.setattr(SupabaseStore, "from_env", lambda: store)

    def list_pending(_repo: str | None) -> list[dict[str, Any]]:
        if remote_fails:
            raise SupabaseStoreError("Upstream unavailable")
        return [
            {
                "approval_request_id": "APR-remote-1",
                "plan_id": "PLAN-remote-1",
                "repository_key": "vishal-lade/test-vulnflow-repo",
                "target_package": "npm:lodash",
                "target_version": "4.17.21",
                "action": "bump",
                "risk_tier": "review",
            }
        ]

    monkeypatch.setattr(store, "list_pending", list_pending)
    queue = approvals.get_approval_queue()
    assert queue.recorded_pending_runs == 1
    assert queue.supabase_status == ("unavailable" if remote_fails else "checked")
    assert queue.organization_slug == "ci-owner"
    if remote_fails:
        assert queue.plans == []
    else:
        assert [plan.id for plan in queue.plans] == ["PLAN-remote-1"]


def test_remote_repo_approval_validation_and_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    assert approvals.validate_approval_repo_target("vishal-lade/test-vulnflow-repo") == "vishal-lade/test-vulnflow-repo"
    monkeypatch.setenv("VULNFLOW_GITHUB_RESUME_WORKFLOW", "vulnflow.yml")
    monkeypatch.setattr(approvals.global_approval_gate, "record_decision", lambda **_kw: True)
    monkeypatch.setattr(approvals.global_approval_gate, "get_resolution", lambda _pid: {"run_id": "RUN-ci-1"})
    monkeypatch.setattr(
        approvals.github_mcp_bridge,
        "trigger_workflow_dispatch",
        lambda **_kw: {"status": "dispatched"},
    )

    res = approvals.submit_approval(
        plan_id="PLAN-remote-1",
        approved=True,
        reviewer="lead@corp.internal",
        reviewer_group="security",
        reason="Approved in UI",
        repo_path="vishal-lade/test-vulnflow-repo",
        resume=True,
    )
    assert res.terminal_status == "ci_resume_dispatched"
    assert res.run_id == "RUN-ci-1"
