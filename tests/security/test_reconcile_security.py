"""
tests/security/test_reconcile_security.py
Security and contract tests for cross-run PR reconciliation and single-use approvals.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List

from vulnflow.contracts.remediation_plan import (
    PolicyResult,
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.mcp_servers.git_server import GitServer, mcp as git_mcp
from vulnflow.orchestrator.approval import ApprovalGate
from vulnflow.orchestrator.identity import (
    assign_plan_identity,
    build_pr_marker,
    parse_pr_marker,
)


def _run_git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def test_pr_marker_and_transition_audits_never_contain_secrets(tmp_path: Path) -> None:
    fake_secret = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
    plan = RemediationPlan(
        id="PLAN-sec-1",
        finding_ids=["FND-sec-1"],
        root_cause_id="SECRET-aws-access-token",
        target_package="secret:aws-access-token",
        target_version="env-var",
        action=RemediationAction.ROTATE,
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
        policy_result=PolicyResult(status="review", reason=f"Detected token {fake_secret}"),
        evidence=[{"rule_id": "aws-access-token", "file_path": "app.py"}],
    )
    assign_plan_identity(plan, repo_id="acme/demo")
    marker = build_pr_marker(plan.plan_key or "", plan.fingerprint or "", "RUN-sec")
    assert fake_secret not in marker
    parsed = parse_pr_marker(marker)
    assert parsed is not None
    assert parsed["plan_key"] == plan.plan_key
    assert parsed["fingerprint"] == plan.fingerprint

    gate = ApprovalGate(persistence_file=tmp_path / ".vulnflow" / "approvals.json")
    state = VulnFlowState(run_id="RUN-sec", repo_path=str(tmp_path), plans=[plan])
    gate.resolve_plan(state, plan)
    gate.record_decision(
        plan.id,
        approved=True,
        reviewer="sec@corp.internal",
        reason=f"Rotated {fake_secret}",
        repo_path=str(tmp_path),
    )
    gate.record_applied_pr(state, plan, 99, "https://github.com/acme/demo/pull/99", repo_path=str(tmp_path))

    serialized = json.dumps(state.audit_events)
    assert fake_secret not in serialized


def test_pr_create_refuses_force_with_lease_when_not_bot_authored_only(tmp_path: Path) -> None:
    work = tmp_path / "work"
    remote = tmp_path / "remote.git"
    work.mkdir()
    remote.mkdir()
    _run_git(remote, "init", "--bare")
    _run_git(work, "init", "-b", "main")
    _run_git(work, "config", "user.name", "VulnFlow Bot")
    _run_git(work, "config", "user.email", "bot@vulnflow.dev")
    (work / "a.txt").write_text("base\n", encoding="utf-8")
    _run_git(work, "add", "a.txt")
    _run_git(work, "commit", "-m", "base")
    _run_git(work, "remote", "add", "origin", str(remote))
    _run_git(work, "checkout", "-b", "vulnflow/fix-guard")
    (work / "a.txt").write_text("fix\n", encoding="utf-8")
    _run_git(work, "add", "a.txt")
    _run_git(work, "commit", "-m", "fix")
    rev = _run_git(work, "rev-parse", "HEAD")

    class MinimalBridge:
        token = "fake-token"

        @staticmethod
        def list_pull_requests(*args: Any, **kwargs: Any) -> List[Dict[str, Any]]:
            del args, kwargs
            return []

    srv = GitServer()
    from unittest.mock import patch

    with (
        patch.object(srv, "_bridge", return_value=MinimalBridge()),
        patch.object(srv, "_extract_repo_name", return_value="acme/demo"),
    ):
        res = srv.pr_create(
            "vulnflow/fix-guard",
            "body",
            repo_dir=str(work),
            expected_revision=rev,
            expected_remote_sha="deadbeef",
            bot_authored_only=False,
        )

    assert res["status"] == "failed"
    assert "non-bot commits" in res["error"]


def test_reconcile_mcp_tools_registered_with_json_schemas() -> None:
    tool_names = {t["name"]: t for t in git_mcp.list_tools()}
    for name in ("git_inspect_remote", "pr_list", "pr_get", "pr_update", "pr_create"):
        assert name in tool_names
        assert tool_names[name]["inputSchema"]["type"] == "object"
