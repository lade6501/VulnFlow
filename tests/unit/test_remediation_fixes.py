"""
tests/unit/test_remediation_fixes.py
Regression tests for secret rotation matching, path checks, branch reuse, and retry routing.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from vulnflow.agents.secrets import SecretsAgent
from vulnflow.contracts.remediation_plan import (
    PolicyResult,
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.mcp_servers.git_server import GitServer
from vulnflow.orchestrator.nodes import fix_node
from vulnflow.orchestrator.nodes import test_node as orchestrator_test_node
from vulnflow.orchestrator.routing import route_after_test


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@vulnflow.dev"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "VulnFlow Test"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )


def test_secrets_agent_remediates_inline_kwargs_assert_and_fstring() -> None:
    agent = SecretsAgent()

    # 1. Constructor keyword argument alongside non-secret kwarg
    src_kwarg = 'client = Client(host="example.com", api_key="AKIAIOSFODNN7EXAMPLE")\n'
    patched, diff = agent.remediate_code(src_kwarg, ".py", "aws-access-key", line_no=1)
    assert "AKIAIOSFODNN7EXAMPLE" not in patched
    assert 'host="example.com"' in patched
    assert 'api_key=os.getenv("API_KEY", "")' in patched
    assert patched.startswith("import os\n")
    assert diff

    # 2. Assert equality comparison
    src_assert = 'assert token == "ghp_1234567890abcdef1234"\n'
    patched_assert, _ = agent.remediate_code(src_assert, ".py", "github-pat", line_no=1)
    assert "ghp_1234567890abcdef1234" not in patched_assert
    assert 'assert token == os.getenv("TOKEN", "")' in patched_assert

    # 3. f-string assignment
    src_fstr = 'auth_header = f"Bearer AKIAIOSFODNN7EXAMPLE"\n'
    patched_fstr, _ = agent.remediate_code(src_fstr, ".py", "aws-access-key", line_no=1)
    assert "AKIAIOSFODNN7EXAMPLE" not in patched_fstr
    assert 'auth_header = os.getenv("AUTH_HEADER", "")' in patched_fstr

    # 4. Bare string literal argument
    src_bare = 'connect("AKIAIOSFODNN7EXAMPLE")\n'
    patched_bare, _ = agent.remediate_code(src_bare, ".py", "aws-access-key", line_no=1)
    assert "AKIAIOSFODNN7EXAMPLE" not in patched_bare
    assert 'connect(os.getenv("AWS_ACCESS_KEY", ""))' in patched_bare

    # 5. Does not re-match an already-migrated os.getenv() call
    already = 'import os\nAPI_KEY = os.getenv("API_KEY", "")\n'
    unchanged, empty_diff = agent.remediate_code(already, ".py", "aws-access-key", line_no=2)
    assert unchanged == already
    assert empty_diff == ""


def test_fix_node_secret_rotation_handles_relative_segments_and_zero_diff(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    (tmp_path / "src").mkdir()
    app_file = tmp_path / "src" / "app.py"
    app_file.write_text('client = Client(api_key="AKIAIOSFODNN7EXAMPLE")\n', encoding="utf-8")
    empty_target = tmp_path / "README.md"
    empty_target.write_text("# No secrets here\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=tmp_path, check=True, capture_output=True)

    # Unnormalized relative path (./src/../src/app.py) must be accepted inside repo
    plan_ok = RemediationPlan(
        id="PLAN-SEC-REL",
        finding_ids=["FND-1"],
        root_cause_id="secret:aws-access-key",
        action=RemediationAction.ROTATE,
        target_package="secret:aws-access-key",
        target_version="env-var",
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        evidence=[{"rule_id": "aws-access-key", "file_path": "./src/../src/app.py", "line": 1}],
    )
    out = fix_node(VulnFlowState(repo_path=str(tmp_path), approved_plans=[plan_ok]))
    assert len(out.patches) == 1
    show = subprocess.run(
        ["git", "show", f"{out.patches[0]['branch']}:src/app.py"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "AKIAIOSFODNN7EXAMPLE" not in show
    assert 'os.getenv("API_KEY", "")' in show

    # Zero-diff rotation must not crash with RuntimeError("nothing to commit, working tree clean")
    plan_noop = RemediationPlan(
        id="PLAN-SEC-NOOP",
        finding_ids=["FND-2"],
        root_cause_id="secret:generic-noop",
        action=RemediationAction.ROTATE,
        target_package="secret:generic-noop",
        target_version="env-var",
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        evidence=[{"rule_id": "generic-noop", "file_path": "README.md", "line": 1}],
    )
    noop_out = fix_node(VulnFlowState(repo_path=str(tmp_path), approved_plans=[plan_noop]))
    assert noop_out.patches == []


def test_fix_node_secret_rotation_rejects_path_traversal(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    (tmp_path / "dummy.txt").write_text("ok\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    plan_escape = RemediationPlan(
        id="PLAN-SEC-ESC",
        finding_ids=["FND-ESC"],
        root_cause_id="secret:escape",
        action=RemediationAction.ROTATE,
        target_package="secret:escape",
        target_version="env-var",
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        evidence=[{"rule_id": "aws-access-key", "file_path": "../outside.py", "line": 1}],
    )
    with pytest.raises(RuntimeError, match="outside its tracked repository path"):
        fix_node(VulnFlowState(repo_path=str(tmp_path), approved_plans=[plan_escape]))


def test_git_branch_reuses_existing_branch_on_resume(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    (tmp_path / "file.txt").write_text("base\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=tmp_path, check=True, capture_output=True)
    base_branch = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    gs = GitServer()
    assert gs.git_branch("vulnflow/fix-resume", str(tmp_path))["status"] == "created"
    assert gs.git_has_branch("vulnflow/fix-resume", str(tmp_path)) is True
    assert gs.git_checkout(base_branch, str(tmp_path))["status"] == "checked_out"

    # Calling git_branch again without replace_existing=True (fresh state on resume) must succeed
    res = gs.git_branch("vulnflow/fix-resume", str(tmp_path), base_branch=base_branch)
    assert res["status"] == "created"


def test_secret_plan_retry_available_and_verification_unavailable_routing(tmp_path: Path) -> None:
    plan = RemediationPlan(
        id="PLAN-SEC-RETRY",
        finding_ids=["FND-1"],
        root_cause_id="secret:credentials",
        action=RemediationAction.ROTATE,
        target_package="secret:credentials",
        target_version="env-var",
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
        policy_result=PolicyResult(status="approved"),
    )
    state = VulnFlowState(
        repo_path=str(tmp_path),
        ecosystem="pip",
        approved_plans=[plan],
        patches=[{"plan_id": plan.id, "branch": "vulnflow/fix-secret-credentials", "file": "app.py"}],
        max_retries=2,
    )

    fail_res = {
        "passed": False,
        "build_clean": False,
        "verification_available": True,
        "output": "AssertionError: test failed",
        "exit_code": 1,
    }
    with patch("vulnflow.orchestrator.nodes.build_server.build_test", return_value=fail_res):
        state = orchestrator_test_node(state)

    assert state.test_results[0]["retry_available"] is True
    assert plan.risk_tier == RiskTier.REVIEW
    assert route_after_test(state) == "fix"
    assert state.retry_count == 1

    # Once retry budget is exhausted, route_after_test must escalate to exception
    state.retry_count = state.max_retries
    assert route_after_test(state) == "exception"

    # Unavailable verification (e.g. Docker/test suite missing) routes straight to exception
    state.retry_count = 0
    state.test_results = [
        {"passed": False, "build_clean": False, "verification_available": False, "retry_available": True}
    ]
    assert route_after_test(state) == "exception"


def test_state_max_retries_reads_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VULNFLOW_MAX_RETRIES", raising=False)
    assert VulnFlowState().max_retries == 2

    monkeypatch.setenv("VULNFLOW_MAX_RETRIES", "5")
    assert VulnFlowState().max_retries == 5
    assert VulnFlowState(max_retries=4).max_retries == 4

    monkeypatch.setenv("VULNFLOW_MAX_RETRIES", "-3")
    assert VulnFlowState().max_retries == 0

    monkeypatch.setenv("VULNFLOW_MAX_RETRIES", "invalid")
    assert VulnFlowState().max_retries == 2
