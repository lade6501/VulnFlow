"""Tests for checkout-stable fingerprints, version extraction, verify retry, and partial PR creation."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from vulnflow.agents.fixer import FixerAgent
from vulnflow.agents.planner import PlannerAgent
from vulnflow.contracts.finding import Finding, FindingType, LocationInfo, SeverityLevel
from vulnflow.contracts.remediation_plan import (
    PolicyResult,
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.orchestrator.graph import VulnFlowWorkflow
from vulnflow.orchestrator.identity import compute_plan_fingerprint
from vulnflow.orchestrator.nodes import pr_node, verify_node
from vulnflow.orchestrator.routing import route_after_verify
from vulnflow.policy.engine import extract_version_tokens
from vulnflow.store.supabase_store import plan_fingerprint


def test_plan_fingerprint_is_stable_across_finding_id_checkouts() -> None:
    p_local = RemediationPlan(
        id="PLAN-1",
        finding_ids=["FND-local-1", "FND-local-2"],
        root_cause_id="PKG-npm:express",
        target_package="npm:express",
        target_version="5.0.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        evidence=[{"cve": "CVE-2024-43796"}],
    )
    p_ci = RemediationPlan(
        id="PLAN-1",
        finding_ids=["FND-runner-a", "FND-runner-b"],
        root_cause_id="PKG-npm:express",
        target_package="npm:express",
        target_version="5.0.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        evidence=[{"cve": "CVE-2024-43796"}],
    )
    assert compute_plan_fingerprint(p_local) == compute_plan_fingerprint(p_ci)
    assert plan_fingerprint(p_local) == plan_fingerprint(p_ci)

    p_bumped = RemediationPlan.from_dict(p_ci.to_dict())
    p_bumped.target_version = "5.1.0"
    assert compute_plan_fingerprint(p_bumped) != compute_plan_fingerprint(p_ci)


def test_planner_extracts_clean_tokens_and_prefers_confirmed() -> None:
    tokens = extract_version_tokens([">= 1.18.0, < 2.0.0", "1.19.0", "<3.0.0"])
    assert tokens == ["1.18.0", "1.19.0"]

    finding = Finding(
        id="FND-AX-1",
        type=FindingType.VULN,
        scanner="trivy",
        repo="/tmp/repo",
        package="npm:axios",
        version="0.18.0",
        cve=["CVE-2026-0001"],
        severity=SeverityLevel.HIGH,
        location=LocationInfo(file_path="package.json"),
        fix_versions=[">= 1.18.0, < 2.0.0", "1.19.0"],
    )

    def fake_reg(pkg: str, version: str, ecosystem: str = "npm") -> dict[str, object]:
        if version == "1.19.0":
            return {"available": True, "confirmed": False, "reason": "Registry unavailable"}
        return {"available": True, "confirmed": True}

    with patch("vulnflow.agents.planner.registry_check", side_effect=fake_reg):
        plan = PlannerAgent(enable_llm=False).plan_remediation(
            root_cause_id="PKG-npm:axios",
            findings=[finding],
            ecosystem="npm",
        )

    assert plan.target_version == "1.18.0"


def test_suggest_verify_retry_uses_rescan_and_latest_fallback() -> None:
    plan = RemediationPlan(
        id="PLAN-AX",
        finding_ids=["FND-1"],
        root_cause_id="PKG-npm:axios",
        target_package="npm:axios",
        target_version="1.18.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        evidence=[],
    )
    agent = FixerAgent()

    with (
        patch("vulnflow.agents.fixer.policy_check", return_value={"status": "approved"}),
        patch("vulnflow.agents.fixer.registry_check", return_value={"available": True, "confirmed": True}),
        patch("vulnflow.agents.fixer.latest_version", return_value="1.21.0"),
    ):
        # 1. Direct finding on target package with fix_versions picks rescan fix
        direct = agent.suggest_verify_retry(
            plan,
            [{"id": "FND-NEW-1", "package": "npm:axios", "fix_versions": ["1.20.0"]}],
            new_finding_ids=["FND-NEW-1"],
            unresolved_finding_ids=[],
            tried_versions={"1.18.0"},
            ecosystem="npm",
        )
        assert direct == "1.20.0"

        # 2. Transitive finding with no direct axios fix falls back to latest_version
        transitive = agent.suggest_verify_retry(
            plan,
            [{"id": "FND-NEW-2", "package": "npm:follow-redirects", "fix_versions": ["1.15.9"]}],
            new_finding_ids=["FND-NEW-2"],
            unresolved_finding_ids=[],
            tried_versions={"1.18.0"},
            ecosystem="npm",
        )
        assert transitive == "1.21.0"


def test_workflow_verify_retry_fixes_and_opens_pr(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps({"name": "app", "version": "1.0.0", "dependencies": {"axios": "0.18.0"}}),
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    base_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()

    finding = Finding(
        id="FND-BASE-1",
        type=FindingType.VULN,
        scanner="trivy",
        repo=str(repo),
        package="npm:axios",
        version="0.18.0",
        cve=["CVE-2025-1"],
        severity=SeverityLevel.HIGH,
        location=LocationInfo(file_path="package.json"),
        fix_versions=["1.18.0"],
    )
    plan = RemediationPlan(
        id="PLAN-AX",
        finding_ids=["FND-BASE-1"],
        root_cause_id="PKG-npm:axios",
        target_package="npm:axios",
        target_version="1.18.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.AUTO,
        requires_approval=False,
        policy_result=PolicyResult(status="approved"),
        branch_name="vulnflow/fix-npm-axios-test",
    )

    state = VulnFlowState(
        run_id="RUN-RETRY",
        repo_path=str(repo),
        mode="pr",
        ecosystem="npm",
        terminal_status="pending_approval",
        findings=[finding],
        plans=[plan],
    )

    def fake_build(repo_path: str, branch: str, ecosystem: str) -> dict[str, object]:
        rev = subprocess.run(
            ["git", "rev-parse", branch], cwd=repo_path, check=True, capture_output=True, text=True
        ).stdout.strip()
        return {"branch": branch, "revision": rev, "build_clean": True, "passed": True, "exit_code": 0}

    def fake_scan(*, repo: str, scanner: str, branch: str | None = None, finding_types: list[str] | None = None) -> dict[str, object]:
        if branch == base_sha:
            return {"executed": True, "complete": True, "revision": base_sha, "findings": [finding.to_dict()]}
        rev = subprocess.run(
            ["git", "rev-parse", branch or "HEAD"], cwd=repo, check=True, capture_output=True, text=True
        ).stdout.strip()
        pkg_text = subprocess.run(
            ["git", "show", f"{branch}:package.json"], cwd=repo, check=True, capture_output=True, text=True
        ).stdout
        if '"1.18.0"' in pkg_text:
            return {
                "executed": True,
                "complete": True,
                "revision": rev,
                "findings": [
                    {
                        "id": "FND-NEW-AXIOS",
                        "package": "npm:axios",
                        "version": "1.18.0",
                        "fix_versions": ["1.20.0"],
                    }
                ],
                "dependencies": [{"package": "npm:axios", "version": "1.18.0", "ecosystem": "npm"}],
            }
        return {
            "executed": True,
            "complete": True,
            "revision": rev,
            "findings": [],
            "dependencies": [{"package": "npm:axios", "version": "1.20.0", "ecosystem": "npm"}],
        }

    with (
        patch("vulnflow.orchestrator.nodes.build_server.build_test", side_effect=fake_build),
        patch("vulnflow.agents.verifier.scan_server.scan_verify", side_effect=fake_scan),
        patch("vulnflow.orchestrator.nodes.scan_server.scan_verify", side_effect=fake_scan),
        patch("vulnflow.orchestrator.nodes.registry_check", return_value={"available": True, "confirmed": True}),
        patch("vulnflow.agents.fixer.registry_check", return_value={"available": True, "confirmed": True}),
        patch("vulnflow.agents.fixer.policy_check", return_value={"status": "approved"}),
        patch("vulnflow.agents.fixer.latest_version", return_value="1.20.0"),
        patch(
            "vulnflow.orchestrator.nodes.git_server.pr_create",
            return_value={"status": "opened", "pr_number": 99, "pr_url": "https://github.com/o/r/pull/99"},
        ) as pr_mock,
    ):
        final = VulnFlowWorkflow().execute(state)

    assert final.terminal_status == "completed"
    assert final.exit_code == 0
    assert final.blocking_reason is None
    assert final.retry_count == 1
    assert plan.target_version == "1.20.0"
    assert len(final.pull_requests) == 1
    assert pr_mock.call_args.kwargs["title"].endswith("to 1.20.0 [VulnFlow]")


def test_partial_verification_opens_prs_only_for_verified_branches(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True, capture_output=True)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    p_ax = RemediationPlan(
        id="PLAN-AX",
        finding_ids=["FND-AX"],
        root_cause_id="PKG-npm:axios",
        target_package="npm:axios",
        target_version="1.18.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.AUTO,
        branch_name="vulnflow/fix-npm-axios",
    )
    p_ur = RemediationPlan(
        id="PLAN-UR",
        finding_ids=["FND-UR"],
        root_cause_id="PKG-pip:urllib3",
        target_package="pip:urllib3",
        target_version="2.8.0",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.AUTO,
        branch_name="vulnflow/fix-pip-urllib3",
    )
    state = VulnFlowState(
        run_id="RUN-PARTIAL",
        repo_path=str(repo),
        mode="pr",
        ecosystem="npm",
        plans=[p_ax, p_ur],
        approved_plans=[p_ax, p_ur],
        patches=[
            {"plan_id": "PLAN-AX", "branch": "vulnflow/fix-npm-axios", "file": "package.json"},
            {"plan_id": "PLAN-UR", "branch": "vulnflow/fix-pip-urllib3", "file": "requirements.txt"},
        ],
        verification_results=[
            {"branch": "vulnflow/fix-npm-axios", "verified": False, "details": "12 new finding(s)"},
            {"branch": "vulnflow/fix-pip-urllib3", "verified": True, "revision": "abc123", "details": "Resolved"},
        ],
        terminal_status="failed_verification",
        exit_code=30,
        blocking_reason="Verification failed: 12 new finding(s)",
    )
    assert route_after_verify(state) == "pr"

    with (
        patch("vulnflow.orchestrator.nodes.registry_check", return_value={"confirmed": True}),
        patch(
            "vulnflow.orchestrator.nodes.git_server.pr_create",
            return_value={"status": "opened", "pr_number": 12, "pr_url": "https://github.com/o/r/pull/12"},
        ) as pr_mock,
    ):
        out = pr_node(state)

    assert len(out.pull_requests) == 1
    assert pr_mock.call_count == 1
    assert pr_mock.call_args.kwargs["branch"] == "vulnflow/fix-pip-urllib3"
    assert out.terminal_status == "failed_verification"
    assert out.exit_code == 30
    assert out.error is None
