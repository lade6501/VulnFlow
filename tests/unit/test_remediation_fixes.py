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
from vulnflow.contracts.finding import Finding, FindingType, LocationInfo, SeverityLevel
from vulnflow.contracts.remediation_plan import (
    PolicyResult,
    ReconcileOutcome,
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.mcp_servers import external as external_mcp
from vulnflow.mcp_servers.git_server import GitServer
from vulnflow.orchestrator.identity import assign_plan_identity, build_pr_marker
from vulnflow.orchestrator.nodes import fix_node
from vulnflow.orchestrator.nodes import test_node as orchestrator_test_node
from vulnflow.orchestrator.reconcile import reconcile_node
from vulnflow.orchestrator.routing import route_after_test
from vulnflow.reporting.builder import build_run_report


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


def test_reconcile_isolates_ecosystems_and_does_not_stamp_unrelated_plans_with_pr(
    tmp_path: Path,
) -> None:
    plan_npm_1 = RemediationPlan(
        id="PLAN-NPM-1",
        finding_ids=["FND-NPM-1"],
        root_cause_id="PKG-npm:handlebars",
        target_package="npm:handlebars",
        target_version="4.7.8",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.AUTO,
        policy_result=PolicyResult(status="approved"),
    )
    plan_npm_2 = RemediationPlan(
        id="PLAN-NPM-2",
        finding_ids=["FND-NPM-2"],
        root_cause_id="PKG-npm:axios",
        target_package="npm:axios",
        target_version="1.7.4",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.AUTO,
        policy_result=PolicyResult(status="approved"),
    )
    plan_pip = RemediationPlan(
        id="PLAN-PIP-1",
        finding_ids=["FND-PIP-1"],
        root_cause_id="PKG-pip:lxml",
        target_package="pip:lxml",
        target_version="5.3.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.AUTO,
        policy_result=PolicyResult(status="approved"),
    )
    assign_plan_identity(plan_pip, repo_id="acme/demo")
    pip_marker = build_pr_marker(plan_pip.plan_key or "", plan_pip.fingerprint or "", "RUN-prev")

    class _MockBridge:
        token = "tok"

        def is_configured(self) -> bool:
            return True

        def get_default_branch(self, owner: str, repo: str) -> dict[str, str]:
            del owner, repo
            return {"name": "main", "sha": "base-sha"}

        def get_branch(self, owner: str, repo: str, branch: str) -> dict[str, str] | None:
            del owner, repo
            if branch == plan_pip.branch_name:
                return {"name": branch, "sha": "pip-head"}
            return None

        def list_branch_commits(
            self, owner: str, repo: str, branch: str, base_branch: str | None = None
        ) -> list[dict[str, str]]:
            del owner, repo, branch, base_branch
            return [{"author_email": "bot@vulnflow.dev", "author_name": "VulnFlow Bot"}]

        def list_pull_requests(
            self, owner: str, repo: str, *, head: str | None = None, state: str = "all"
        ) -> list[dict[str, object]]:
            del owner, repo, state
            head_ref = head.split(":", 1)[1] if head and ":" in head else head
            if head_ref == plan_pip.branch_name:
                return [
                    {
                        "pr_number": 7,
                        "pr_url": "https://github.com/acme/demo/pull/7",
                        "state": "open",
                        "body": f"Fix lxml\n\n{pip_marker}",
                        "base_sha": "base-sha",
                        "head_sha": "pip-head",
                    }
                ]
            return []

    findings = [
        Finding(
            id="FND-NPM-1",
            type=FindingType.VULN,
            scanner="trivy",
            repo="acme/demo",
            package="npm:handlebars",
            version="4.7.6",
            cve=["CVE-2021-23369"],
            severity=SeverityLevel.HIGH,
            location=LocationInfo(file_path="package.json"),
        ),
        Finding(
            id="FND-NPM-2",
            type=FindingType.VULN,
            scanner="trivy",
            repo="acme/demo",
            package="npm:axios",
            version="0.21.1",
            cve=["CVE-2021-3749"],
            severity=SeverityLevel.HIGH,
            location=LocationInfo(file_path="package.json"),
        ),
        Finding(
            id="FND-PIP-1",
            type=FindingType.VULN,
            scanner="trivy",
            repo="acme/demo",
            package="pip:lxml",
            version="4.9.1",
            cve=["CVE-2022-2309"],
            severity=SeverityLevel.HIGH,
            location=LocationInfo(file_path="requirements.txt"),
        ),
    ]
    state = VulnFlowState(
        repo_path=str(tmp_path),
        ecosystem="npm",
        findings=findings,
        deduped_findings=findings,
        root_cause_groups=[
            {"root_cause_id": "PKG-npm:handlebars", "findings": [findings[0].to_dict()]},
            {"root_cause_id": "PKG-npm:axios", "findings": [findings[1].to_dict()]},
            {"root_cause_id": "PKG-pip:lxml", "findings": [findings[2].to_dict()]},
        ],
        plans=[plan_npm_1, plan_npm_2, plan_pip],
    )

    git_srv = GitServer()
    with (
        patch.object(external_mcp, "github_mcp_bridge", _MockBridge()),
        patch("vulnflow.orchestrator.reconcile.git_server", git_srv),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
        patch("vulnflow.orchestrator.reconcile.sync_approvals_with_github"),
        patch("vulnflow.orchestrator.reconcile.global_approval_gate.record_applied_pr") as rec_pr,
    ):
        reconcile_node(state)

    # Each plan gets its own isolated per-plan branch by default; pip:lxml keeps PR #7
    assert plan_npm_1.branch_name != plan_npm_2.branch_name
    assert plan_npm_1.branch_name != plan_pip.branch_name
    assert plan_npm_2.branch_name != plan_pip.branch_name
    assert (plan_npm_1.branch_name or "").startswith("vulnflow/fix-")
    assert (plan_npm_2.branch_name or "").startswith("vulnflow/fix-")
    assert (plan_pip.branch_name or "").startswith("vulnflow/fix-")
    assert plan_npm_1.reconcile_outcome == ReconcileOutcome.CREATED.value
    assert plan_npm_2.reconcile_outcome == ReconcileOutcome.CREATED.value
    assert plan_npm_1.existing_pr_number is None
    assert plan_npm_2.existing_pr_number is None
    assert plan_pip.reconcile_outcome == ReconcileOutcome.UNCHANGED.value
    assert plan_pip.existing_pr_number == 7
    assert rec_pr.call_count == 1

    # Also verify that even on a shared branch, an open PR without a plan's marker does not mark it "fix in progress"
    plan_npm_3 = RemediationPlan(
        id="PLAN-NPM-3",
        finding_ids=["FND-NPM-2"],
        root_cause_id="PKG-npm:axios",
        target_package="npm:axios",
        target_version="1.7.4",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.AUTO,
        policy_result=PolicyResult(status="approved"),
        branch_name=plan_pip.branch_name,
    )
    assign_plan_identity(plan_npm_3, repo_id="acme/demo")
    shared_state = VulnFlowState(
        repo_path=str(tmp_path),
        ecosystem="npm",
        findings=findings,
        deduped_findings=findings,
        root_cause_groups=[
            {"root_cause_id": "PKG-npm:axios", "findings": [findings[1].to_dict()]},
            {"root_cause_id": "PKG-pip:lxml", "findings": [findings[2].to_dict()]},
        ],
        plans=[plan_npm_3, plan_pip],
    )
    with (
        patch.object(external_mcp, "github_mcp_bridge", _MockBridge()),
        patch("vulnflow.orchestrator.reconcile.git_server", git_srv),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
        patch("vulnflow.orchestrator.reconcile.sync_approvals_with_github"),
        patch("vulnflow.orchestrator.reconcile.global_approval_gate.record_applied_pr"),
    ):
        reconcile_node(shared_state)

    assert plan_npm_3.reconcile_outcome == ReconcileOutcome.UPDATED.value
    assert plan_npm_3.existing_pr_number is None
    report = build_run_report(shared_state)
    rc_by_id = {rc.root_cause_id: rc for rc in report.root_causes}
    assert rc_by_id["PKG-pip:lxml"].fix_status_note == "fix in progress (PR #7)"
    assert rc_by_id["PKG-npm:axios"].fix_status_note is None


def test_approve_node_verifies_applied_pr_coverage_and_isolates_plans(tmp_path: Path) -> None:
    from vulnflow.contracts.remediation_plan import PlanLifecycleStatus
    from vulnflow.orchestrator.approval import ApprovalGate
    from vulnflow.orchestrator.nodes import approve_node

    _init_git_repo(tmp_path)
    (tmp_path / "requirements.txt").write_text("urllib3==1.24\nlxml==4.3.0\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    plan_axios = RemediationPlan(
        id="PLAN-AXIOS",
        finding_ids=["FND-AXIOS"],
        root_cause_id="PKG-npm:axios",
        target_package="npm:axios",
        target_version="1.18.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
        policy_result=PolicyResult(status="approved"),
    )
    assign_plan_identity(plan_axios, repo_id="acme/demo")
    axios_marker = build_pr_marker(plan_axios.plan_key or "", plan_axios.fingerprint or "", "RUN-prev")

    plan_urllib3 = RemediationPlan(
        id="PLAN-URLLIB3",
        finding_ids=["FND-URLLIB3"],
        root_cause_id="PKG-pip:urllib3",
        target_package="pip:urllib3",
        target_version="2.8.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
        policy_result=PolicyResult(status="approved"),
    )
    plan_lxml = RemediationPlan(
        id="PLAN-LXML",
        finding_ids=["FND-LXML"],
        root_cause_id="PKG-pip:lxml",
        target_package="pip:lxml",
        target_version="6.1.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
        policy_result=PolicyResult(status="unknown"),
    )
    assign_plan_identity(plan_urllib3, repo_id="acme/demo")
    assign_plan_identity(plan_lxml, repo_id="acme/demo")

    class _MockBridge:
        token = "tok"

        def is_configured(self) -> bool:
            return True

        def get_default_branch(self, owner: str, repo: str) -> dict[str, str]:
            del owner, repo
            return {"name": "main", "sha": "base-sha"}

        def get_branch(self, owner: str, repo: str, branch: str) -> None:
            del owner, repo, branch
            return None

        def list_pull_requests(
            self, owner: str, repo: str, *, head: str | None = None, state: str = "all"
        ) -> list[dict[str, object]]:
            del owner, repo, head, state
            return []

        def get_pull_request(self, owner: str, repo: str, pr_number: int) -> dict[str, object] | None:
            del owner, repo
            if pr_number == 7:
                return {
                    "pr_number": 7,
                    "pr_url": "https://github.com/acme/demo/pull/7",
                    "state": "open",
                    "merged": False,
                    "head_ref": "vulnflow/campaign-old",
                    "body": f"Fix axios\n\n{axios_marker}",
                }
            return None

    gate = ApprovalGate(persistence_file=tmp_path / ".vulnflow" / "approvals.json")
    seed_state = VulnFlowState(
        run_id="RUN-seed",
        repo_path=str(tmp_path),
        ecosystem="pip",
        plans=[plan_urllib3, plan_lxml],
    )
    res_u = gate.resolve_plan(seed_state, plan_urllib3)
    res_l = gate.resolve_plan(seed_state, plan_lxml)

    # Recording an applied PR while a request is still pending must not stamp applied_pr_number.
    gate.record_applied_pr(
        seed_state,
        plan_lxml,
        7,
        "https://github.com/acme/demo/pull/7",
        repo_path=str(tmp_path),
    )
    assert gate._requests[res_l["approval_request_id"]]["applied_pr_number"] is None

    # Simulate stale applied_pr_number=7 on pip:urllib3's approved record (PR #7 only covers axios).
    gate.record_decision(
        plan_urllib3.id,
        approved=True,
        reviewer="sec@corp.internal",
        repo_path=str(tmp_path),
    )
    gate._requests[res_u["approval_request_id"]]["applied_pr_number"] = 7
    gate._requests[res_u["approval_request_id"]]["applied_pr_url"] = "https://github.com/acme/demo/pull/7"
    gate._save_persisted(str(tmp_path))

    run_state = VulnFlowState(
        run_id="RUN-verify-pr",
        repo_path=str(tmp_path),
        ecosystem="pip",
        plans=[plan_urllib3, plan_lxml],
    )
    git_srv = GitServer()
    with (
        patch.object(external_mcp, "github_mcp_bridge", _MockBridge()),
        patch("vulnflow.orchestrator.reconcile.git_server", git_srv),
        patch("vulnflow.orchestrator.nodes.git_server", git_srv),
        patch("vulnflow.orchestrator.approval.git_server", git_srv),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
        patch("vulnflow.orchestrator.nodes.global_approval_gate", gate),
        patch("vulnflow.orchestrator.reconcile.global_approval_gate", gate),
    ):
        reconcile_node(run_state)
        out = approve_node(run_state)

    assert plan_urllib3.branch_name != plan_lxml.branch_name
    assert (plan_urllib3.branch_name or "").startswith("vulnflow/fix-pip-urllib3-")
    assert (plan_lxml.branch_name or "").startswith("vulnflow/fix-pip-lxml-")
    assert [p.id for p in out.approved_plans] == [plan_urllib3.id]
    assert [p.id for p in out.pending_approval_plans] == [plan_lxml.id]
    assert plan_urllib3.reconcile_outcome == ReconcileOutcome.CREATED.value
    assert plan_urllib3.existing_pr_number is None
    assert plan_urllib3.lifecycle_status == PlanLifecycleStatus.APPROVED.value

    fixed = fix_node(out)
    assert len(fixed.patches) == 1
    assert fixed.patches[0]["plan_id"] == plan_urllib3.id
    assert fixed.patches[0]["branch"] == plan_urllib3.branch_name
    assert fixed.patches[0]["is_campaign"] is False
