"""
tests/unit/test_coupled_transitive_campaign.py
Validates automatic coalescing of coupled dependency plans onto one shared campaign branch
and diagnostic hints when an unapproved direct dependency pins an unresolved transitive CVE.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch

from api.routes.approvals import get_approval_queue, get_approval_summary
from vulnflow.cli import cmd_approve
from vulnflow.contracts.finding import Finding, FindingType, LocationInfo, SeverityLevel
from vulnflow.contracts.remediation_plan import (
    PolicyResult,
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.orchestrator.nodes import fix_node as orchestrator_fix_node
from vulnflow.orchestrator.nodes import pr_node as orchestrator_pr_node
from vulnflow.orchestrator.nodes import verify_node as orchestrator_verify_node
from vulnflow.reporting.builder import build_run_report
from vulnflow.reporting.markdown import generate_markdown_report


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "VulnFlow Bot"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "bot@vulnflow.dev"], cwd=str(repo_dir), check=True, capture_output=True)


def test_fix_node_coalesces_coupled_plans_even_without_campaign_batching(tmp_path: Path) -> None:
    """
    When express and body-parser share lockfile/transitive edges (even with prior separate
    branch_names and campaign_batching=False), fix_node coalesces them onto one campaign branch
    while keeping unrelated plans (lodash) isolated.
    """
    _init_git_repo(tmp_path)
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "coupled-demo",
                "version": "1.0.0",
                "dependencies": {
                    "express": "4.16.0",
                    "body-parser": "1.18.2",
                    "lodash": "4.17.15",
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "coupled-demo",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/express": {
                        "version": "4.16.0",
                        "dependencies": {"body-parser": "1.18.2", "qs": "6.5.1"},
                    },
                    "node_modules/body-parser": {
                        "version": "1.18.2",
                        "dependencies": {"qs": "6.5.1"},
                    },
                    "node_modules/lodash": {"version": "4.17.15"},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=str(tmp_path), check=True, capture_output=True)

    f_qs = Finding(
        id="FND-QS",
        type=FindingType.VULN,
        scanner="trivy",
        repo="coupled-demo",
        package="npm:qs",
        version="6.5.1",
        severity=SeverityLevel.HIGH,
        cve=["CVE-2024-99999"],
        location=LocationInfo(file_path="package-lock.json", dependency_path=["express", "qs"]),
    )
    p_express = RemediationPlan(
        id="PLAN-EXPRESS",
        finding_ids=["FND-QS"],
        root_cause_id="PKG-npm:express",
        action=RemediationAction.BUMP,
        target_package="npm:express",
        target_version="5.0.0",
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        branch_name="vulnflow/fix-npm-express-old",
        rationale="Bump express.",
    )
    p_body = RemediationPlan(
        id="PLAN-BODYPARSER",
        finding_ids=["FND-BODY"],
        root_cause_id="PKG-npm:body-parser",
        action=RemediationAction.BUMP,
        target_package="npm:body-parser",
        target_version="2.4.0",
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        branch_name="vulnflow/fix-npm-body-parser-old",
        rationale="Bump body-parser.",
    )
    p_lodash = RemediationPlan(
        id="PLAN-LODASH",
        finding_ids=["FND-LODASH"],
        root_cause_id="PKG-npm:lodash",
        action=RemediationAction.BUMP,
        target_package="npm:lodash",
        target_version="4.17.21",
        risk_tier=RiskTier.AUTO,
        policy_result=PolicyResult(status="approved"),
        rationale="Bump lodash.",
    )

    state = VulnFlowState(
        run_id="run-coupled-01",
        repo_path=str(tmp_path),
        ecosystem="npm",
        findings=[f_qs],
        approved_plans=[p_express, p_body, p_lodash],
    )

    with patch("vulnflow.orchestrator.nodes.build_server.npm_update_lock", return_value={"status": "unchanged"}):
        out = orchestrator_fix_node(state)

    campaign_branches = [b for b in out.created_branches if b.startswith("vulnflow/campaign-")]
    isolated_branches = [b for b in out.created_branches if b.startswith("vulnflow/fix-")]
    assert len(campaign_branches) == 1
    assert len(isolated_branches) == 1
    assert "lodash" in isolated_branches[0]

    campaign_branch = campaign_branches[0]
    express_patch = next(p for p in out.patches if p["plan_id"] == "PLAN-EXPRESS")
    body_patch = next(p for p in out.patches if p["plan_id"] == "PLAN-BODYPARSER")
    lodash_patch = next(p for p in out.patches if p["plan_id"] == "PLAN-LODASH")
    assert express_patch["branch"] == campaign_branch
    assert body_patch["branch"] == campaign_branch
    assert express_patch["is_campaign"] is True
    assert body_patch["is_campaign"] is True
    assert lodash_patch["branch"] == isolated_branches[0]
    assert lodash_patch["is_campaign"] is False

    # Verify both express and body-parser were bumped in package.json on the campaign branch
    pkg_json_on_campaign = subprocess.check_output(
        ["git", "show", f"{campaign_branch}:package.json"],
        cwd=str(tmp_path),
        text=True,
    )
    parsed_pkg = json.loads(pkg_json_on_campaign)
    assert parsed_pkg["dependencies"]["express"] == "5.0.0"
    assert parsed_pkg["dependencies"]["body-parser"] == "2.4.0"
    assert parsed_pkg["dependencies"]["lodash"] == "4.17.15"

    coalesce_audits = [e for e in out.audit_events if e["event_type"] == "COUPLED_PLANS_COALESCED"]
    assert len(coalesce_audits) == 1
    assert set(coalesce_audits[0]["payload"]["plan_ids"]) == {"PLAN-EXPRESS", "PLAN-BODYPARSER"}


def test_verify_node_identifies_holding_unapproved_direct_dependency(tmp_path: Path) -> None:
    """When a transitive finding remains because an unapproved parent pins it, verify_node reports it."""
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "cookie-hold",
                "version": "1.0.0",
                "dependencies": {"express": "5.3.0", "cookie-parser": "1.4.3"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "cookie-hold",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/cookie-parser": {
                        "version": "1.4.3",
                        "dependencies": {"cookie": "0.3.1"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    f_cookie = Finding(
        id="FND-COOKIE",
        type=FindingType.VULN,
        scanner="trivy",
        repo="cookie-hold",
        package="npm:cookie",
        version="0.3.1",
        severity=SeverityLevel.MEDIUM,
        cve=["CVE-2024-47764"],
        location=LocationInfo(file_path="package-lock.json", dependency_path=["express", "cookie"]),
    )
    p_express = RemediationPlan(
        id="PLAN-EXPRESS",
        finding_ids=["FND-COOKIE"],
        root_cause_id="PKG-npm:express",
        action=RemediationAction.BUMP,
        target_package="npm:express",
        target_version="5.3.0",
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
    )
    branch = "vulnflow/fix-npm-express"
    state = VulnFlowState(
        run_id="run-cookie-hold",
        repo_path=str(tmp_path),
        mode="pr",
        ecosystem="npm",
        findings=[f_cookie],
        plans=[p_express],
        approved_plans=[p_express],
        patches=[{"plan_id": p_express.id, "branch": branch, "file": "package.json"}],
        test_results=[{"branch": branch, "passed": True, "build_clean": True, "revision": "rev1"}],
        max_retries=0,
    )

    rescan_payload = {
        "executed": True,
        "complete": True,
        "revision": "rev1",
        "findings": [{"id": "FND-COOKIE", "package": "npm:cookie", "version": "0.3.1"}],
        "dependencies": [{"package": "npm:express", "version": "5.3.0", "ecosystem": "npm"}],
    }
    with (
        patch("vulnflow.agents.verifier.scan_server.scan_verify", return_value=rescan_payload),
        patch("vulnflow.agents.verifier.policy_check", return_value={"status": "approved"}),
    ):
        out = orchestrator_verify_node(state)

    ver = out.verification_results[0]
    assert ver["verified"] is False
    assert ver["holding_direct_dependencies"] == ["cookie-parser"]
    assert "cookie-parser" in ver["details"]


def test_reporting_surfaces_coupled_dependency_bundle_without_double_counting(
    tmp_path: Path,
) -> None:
    """
    When express, body-parser, and cookie-parser share lockfile edges while lodash is independent,
    build_run_report groups the 3 coupled plans into one coupled_dependency_bundle with a single
    batch CLI command and keeps total pending count exact.
    """
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "coupled-report",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/express": {
                        "version": "4.16.0",
                        "dependencies": {"body-parser": "1.18.2", "cookie-parser": "1.4.4", "qs": "6.5.1"},
                    },
                    "node_modules/body-parser": {
                        "version": "1.18.2",
                        "dependencies": {"qs": "6.5.1"},
                    },
                    "node_modules/cookie-parser": {
                        "version": "1.4.4",
                        "dependencies": {"cookie": "0.3.1"},
                    },
                    "node_modules/qs": {"version": "6.5.1"},
                    "node_modules/cookie": {"version": "0.3.1"},
                    "node_modules/lodash": {"version": "4.17.15"},
                },
            }
        ),
        encoding="utf-8",
    )

    findings = [
        Finding(
            id="FND-EXP",
            type=FindingType.VULN,
            scanner="trivy",
            repo=str(tmp_path),
            package="npm:express",
            version="4.16.0",
            cve=["CVE-2024-29041"],
            severity=SeverityLevel.HIGH,
            location=LocationInfo(file_path="package.json"),
        ),
        Finding(
            id="FND-BP",
            type=FindingType.VULN,
            scanner="trivy",
            repo=str(tmp_path),
            package="npm:body-parser",
            version="1.18.2",
            cve=["CVE-2024-45590"],
            severity=SeverityLevel.HIGH,
            location=LocationInfo(file_path="package.json"),
        ),
        Finding(
            id="FND-CP",
            type=FindingType.VULN,
            scanner="trivy",
            repo=str(tmp_path),
            package="npm:cookie-parser",
            version="1.4.4",
            cve=["CVE-2024-47764"],
            severity=SeverityLevel.MEDIUM,
            location=LocationInfo(file_path="package.json"),
        ),
        Finding(
            id="FND-LOD",
            type=FindingType.VULN,
            scanner="trivy",
            repo=str(tmp_path),
            package="npm:lodash",
            version="4.17.15",
            cve=["CVE-2020-8203"],
            severity=SeverityLevel.HIGH,
            location=LocationInfo(file_path="package.json"),
        ),
    ]
    plans = [
        RemediationPlan(
            id="PLAN-EXP",
            root_cause_id="PKG-npm:express",
            finding_ids=["FND-EXP"],
            action=RemediationAction.BUMP,
            target_package="npm:express",
            target_version="5.3.0",
            risk_tier=RiskTier.REVIEW,
            requires_approval=True,
            policy_result=PolicyResult(status="pending_approval"),
        ),
        RemediationPlan(
            id="PLAN-BP",
            root_cause_id="PKG-npm:body-parser",
            finding_ids=["FND-BP"],
            action=RemediationAction.BUMP,
            target_package="npm:body-parser",
            target_version="2.2.2",
            risk_tier=RiskTier.REVIEW,
            requires_approval=True,
            policy_result=PolicyResult(status="pending_approval"),
        ),
        RemediationPlan(
            id="PLAN-CP",
            root_cause_id="PKG-npm:cookie-parser",
            finding_ids=["FND-CP"],
            action=RemediationAction.BUMP,
            target_package="npm:cookie-parser",
            target_version="1.4.7",
            risk_tier=RiskTier.REVIEW,
            requires_approval=True,
            policy_result=PolicyResult(status="pending_approval"),
        ),
        RemediationPlan(
            id="PLAN-LOD",
            root_cause_id="PKG-npm:lodash",
            finding_ids=["FND-LOD"],
            action=RemediationAction.BUMP,
            target_package="npm:lodash",
            target_version="4.17.21",
            risk_tier=RiskTier.REVIEW,
            requires_approval=True,
            policy_result=PolicyResult(status="pending_approval"),
        ),
    ]

    state = VulnFlowState(
        run_id="run-coupled-groups",
        repo_path=str(tmp_path),
        mode="pr",
        ecosystem="npm",
        findings=findings,
        plans=plans,
        pending_approval_plans=plans,
        terminal_status="pending_approval",
        exit_code=10,
    )

    report = build_run_report(state)
    coupled = [g for g in report.approval_groups if g.group_type == "coupled_dependency_bundle"]
    assert len(coupled) == 1
    assert coupled[0].plan_ids == ("PLAN-EXP", "PLAN-BP", "PLAN-CP")
    assert coupled[0].plans_count == 3
    assert "PLAN-EXP,PLAN-BP,PLAN-CP" in coupled[0].cli_command
    assert "qs" in coupled[0].description or "cookie" in coupled[0].description

    # Uncoupled lodash remains in standard unapproved group and total pending sum stays exact (3 + 1 = 4)
    assert sum(g.plans_count for g in report.approval_groups) == 4
    assert any(d.category == "coupled_dependencies" for d in report.strategic_decisions)

    md = generate_markdown_report(report)
    assert "Coupled dependency bundle command(s)" in md
    assert "vulnflow approve --plan-id PLAN-EXP,PLAN-BP,PLAN-CP" in md


def test_cmd_approve_handles_comma_separated_coupled_bundle_ids() -> None:
    recorded: list[str] = []

    def _fake_record(**kwargs: object) -> bool:
        recorded.append(str(kwargs["plan_id"]))
        return True

    args = argparse.Namespace(
        plan_id="PLAN-EXP,PLAN-BP,PLAN-CP",
        all=False,
        reject=False,
        reviewer="sec-lead",
        reviewer_group="security",
        reason="Approve coupled express bundle",
        repo=".",
        resume=False,
    )
    with patch("vulnflow.orchestrator.approval.global_approval_gate.record_decision", side_effect=_fake_record):
        rc = cmd_approve(args)

    assert rc == 0
    assert recorded == ["PLAN-EXP", "PLAN-BP", "PLAN-CP"]


def test_approval_queue_annotates_coupled_peer_plan_ids(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "queue-coupled",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/express": {
                        "version": "4.16.0",
                        "dependencies": {"body-parser": "1.18.2", "qs": "6.5.1"},
                    },
                    "node_modules/body-parser": {
                        "version": "1.18.2",
                        "dependencies": {"qs": "6.5.1"},
                    },
                    "node_modules/lodash": {"version": "4.17.15"},
                },
            }
        ),
        encoding="utf-8",
    )
    vdir = tmp_path / ".vulnflow"
    vdir.mkdir(parents=True, exist_ok=True)
    (vdir / "pending_state.json").write_text(
        json.dumps(
            {
                "repo_path": str(tmp_path),
                "ecosystem": "npm",
                "findings": [
                    {
                        "id": "FND-EXP",
                        "type": "dependency",
                        "package": "npm:express",
                        "version": "4.16.0",
                        "severity": "high",
                    },
                    {
                        "id": "FND-BP",
                        "type": "dependency",
                        "package": "npm:body-parser",
                        "version": "1.18.2",
                        "severity": "high",
                    },
                    {
                        "id": "FND-LOD",
                        "type": "dependency",
                        "package": "npm:lodash",
                        "version": "4.17.15",
                        "severity": "high",
                    },
                ],
                "pending_approval_plans": [
                    {
                        "id": "PLAN-EXP",
                        "root_cause_id": "PKG-npm:express",
                        "finding_ids": ["FND-EXP"],
                        "action": "bump",
                        "target_package": "npm:express",
                        "target_version": "5.3.0",
                        "risk_tier": "review",
                    },
                    {
                        "id": "PLAN-BP",
                        "root_cause_id": "PKG-npm:body-parser",
                        "finding_ids": ["FND-BP"],
                        "action": "bump",
                        "target_package": "npm:body-parser",
                        "target_version": "2.2.2",
                        "risk_tier": "review",
                    },
                    {
                        "id": "PLAN-LOD",
                        "root_cause_id": "PKG-npm:lodash",
                        "finding_ids": ["FND-LOD"],
                        "action": "bump",
                        "target_package": "npm:lodash",
                        "target_version": "4.17.21",
                        "risk_tier": "review",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    with (
        patch("api.routes.approvals.SupabaseStore.from_env", return_value=None),
        patch("api.routes.approvals.default_run_store.list_runs", return_value=[]),
        patch("api.routes.approvals._is_pending_locally", return_value=True),
        patch("api.routes.approvals.validate_repo_path", return_value=str(tmp_path)),
    ):
        queue = get_approval_queue(repo_path=str(tmp_path))

    by_id = {p.id: p for p in queue.plans}
    assert by_id["PLAN-EXP"].coupled_plan_ids == ["PLAN-BP"]
    assert by_id["PLAN-EXP"].coupled_packages == ["npm:body-parser"]
    assert "body-parser" in by_id["PLAN-EXP"].shared_dependencies
    assert by_id["PLAN-EXP"].coupled_reason is not None
    assert "npm:body-parser" in by_id["PLAN-EXP"].coupled_reason
    assert by_id["PLAN-BP"].coupled_plan_ids == ["PLAN-EXP"]
    assert by_id["PLAN-BP"].coupled_packages == ["npm:express"]
    assert by_id["PLAN-BP"].coupled_reason is not None
    dumped = by_id["PLAN-EXP"].model_dump(mode="json", by_alias=True)
    assert "sharedDependencies" in dumped and dumped["coupledReason"]
    assert by_id["PLAN-LOD"].coupled_plan_ids == []
    assert by_id["PLAN-LOD"].shared_dependencies == []
    assert by_id["PLAN-LOD"].coupled_reason is None


def test_pr_node_does_not_reuse_single_branch_remote_sha_for_coalesced_campaign_branch(
    tmp_path: Path,
) -> None:
    """
    Reproduces stale-info push failure when PLAN-EXP reconciled against vulnflow/fix-npm-express
    (outcome='updated', expected_remote_sha='old-express-sha') and PLAN-BP reconciled against
    vulnflow/fix-npm-body-parser (outcome='created'), then fix_node coalesced both onto
    vulnflow/campaign-0140da11. pr_node must inspect vulnflow/campaign-0140da11 instead of
    passing old-express-sha to force-with-lease.
    """
    campaign_branch = "vulnflow/campaign-0140da11"
    p_exp = RemediationPlan(
        id="PLAN-EXP",
        root_cause_id="PKG-npm:express",
        finding_ids=["FND-1"],
        action=RemediationAction.BUMP,
        target_package="npm:express",
        target_version="5.3.0",
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        branch_name=campaign_branch,
    )
    p_bp = RemediationPlan(
        id="PLAN-BP",
        root_cause_id="PKG-npm:body-parser",
        finding_ids=["FND-2"],
        action=RemediationAction.BUMP,
        target_package="npm:body-parser",
        target_version="2.4.0",
        risk_tier=RiskTier.REVIEW,
        policy_result=PolicyResult(status="approved"),
        branch_name=campaign_branch,
    )
    state = VulnFlowState(
        run_id="run-stale-sha-fix",
        repo_path=str(tmp_path),
        mode="pr",
        ecosystem="npm",
        plans=[p_exp, p_bp],
        approved_plans=[p_exp, p_bp],
        reconciliations=[
            {
                "plan_id": "PLAN-EXP",
                "branch": "vulnflow/fix-npm-express",
                "outcome": "updated",
                "expected_remote_sha": "old-express-sha-should-not-leak",
                "bot_authored_only": True,
            },
            {
                "plan_id": "PLAN-BP",
                "branch": "vulnflow/fix-npm-body-parser",
                "outcome": "created",
                "bot_authored_only": True,
            },
        ],
        patches=[
            {"plan_id": "PLAN-EXP", "branch": campaign_branch, "is_campaign": True},
            {"plan_id": "PLAN-BP", "branch": campaign_branch, "is_campaign": True},
        ],
        test_results=[{"branch": campaign_branch, "passed": True, "revision": "rev-camp"}],
        verification_results=[
            {
                "branch": campaign_branch,
                "verified": True,
                "rescan_clean": True,
                "revision": "rev-camp",
            }
        ],
    )

    pr_calls: list[dict[str, Any]] = []

    def _fake_pr_create(**kwargs: Any) -> dict[str, Any]:
        pr_calls.append(kwargs)
        return {
            "status": "opened",
            "pr_number": 42,
            "pr_url": "https://github.com/org/repo/pull/42",
            "branch": kwargs["branch"],
        }

    with (
        patch(
            "vulnflow.orchestrator.nodes.registry_check",
            return_value={"confirmed": True, "version": "5.3.0"},
        ),
        patch(
            "vulnflow.orchestrator.nodes.git_server.git_inspect_remote",
            return_value={
                "status": "ok",
                "branch": None,
                "pull_requests": [],
                "bot_authored_only": True,
            },
        ) as inspect_mock,
        patch("vulnflow.orchestrator.nodes.git_server.pr_create", side_effect=_fake_pr_create),
    ):
        out = orchestrator_pr_node(state)

    inspect_mock.assert_called_once_with(branch=campaign_branch, repo_dir=str(tmp_path))
    assert len(pr_calls) == 1
    assert pr_calls[0]["branch"] == campaign_branch
    assert pr_calls[0].get("expected_remote_sha") is None
    assert pr_calls[0].get("update_existing") is not True
    assert out.terminal_status == "completed"
    assert out.exit_code == 0


def test_multi_parent_transitive_creates_coupled_cookie_parser_plan_with_parent_version(
    tmp_path: Path,
) -> None:
    """
    When express and cookie-parser in package.json both pin vulnerable npm:cookie@0.3.1
    in package-lock.json, RootCauseAgent attributes cookie@0.3.1 to BOTH direct parents
    deterministically, and PlannerAgent proposes cookie-parser@1.4.7 (parent latest version)
    rather than cookie's 0.7.0 child version.
    """
    from vulnflow.agents.planner import PlannerAgent
    from vulnflow.agents.rootcause import RootCauseAgent

    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "cookie-multi-parent",
                "version": "1.0.0",
                "dependencies": {
                    "express": "4.16.0",
                    "cookie-parser": "1.4.3",
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "cookie-multi-parent",
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"express": "4.16.0", "cookie-parser": "1.4.3"}},
                    "node_modules/express": {
                        "version": "4.16.0",
                        "dependencies": {"cookie": "0.3.1"},
                    },
                    "node_modules/cookie-parser": {
                        "version": "1.4.3",
                        "dependencies": {"cookie": "0.3.1"},
                    },
                    "node_modules/cookie": {"version": "0.3.1"},
                },
            }
        ),
        encoding="utf-8",
    )

    f_cookie = Finding(
        id="FND-COOKIE",
        type=FindingType.VULN,
        scanner="trivy",
        repo=str(tmp_path),
        package="npm:cookie",
        version="0.3.1",
        cve=["CVE-2024-47764"],
        fix_versions=["0.7.0"],
        severity=SeverityLevel.MEDIUM,
        location=LocationInfo(file_path="package-lock.json"),
    )
    f_express = Finding(
        id="FND-EXPRESS",
        type=FindingType.VULN,
        scanner="trivy",
        repo=str(tmp_path),
        package="npm:express",
        version="4.16.0",
        cve=["CVE-2024-29041"],
        fix_versions=["5.3.0"],
        severity=SeverityLevel.HIGH,
        location=LocationInfo(file_path="package-lock.json"),
    )

    rc_agent = RootCauseAgent()
    groups = rc_agent.group_findings([f_cookie, f_express], repo_path=str(tmp_path), ecosystem="npm")
    by_rc = {g["root_cause_id"]: g for g in groups}
    assert "PKG-npm:cookie-parser" in by_rc
    assert "PKG-npm:express" in by_rc
    assert any(f["id"] == "FND-COOKIE" for f in by_rc["PKG-npm:cookie-parser"]["findings"])
    assert any(f["id"] == "FND-COOKIE" for f in by_rc["PKG-npm:express"]["findings"])

    planner = PlannerAgent(enable_llm=False)
    with (
        patch("vulnflow.agents.planner.latest_version", return_value="1.4.7"),
        patch(
            "vulnflow.agents.planner.registry_check",
            return_value={"available": True, "confirmed": True},
        ),
    ):
        cp_plan = planner.plan_remediation(
            root_cause_id="PKG-npm:cookie-parser",
            findings=[f_cookie],
            ecosystem="npm",
            is_transitive=True,
        )
        exp_plan = planner.plan_remediation(
            root_cause_id="PKG-npm:express",
            findings=[f_cookie, f_express],
            ecosystem="npm",
            is_transitive=True,
        )

    assert cp_plan.target_version == "1.4.7"
    assert exp_plan.target_version == "5.3.0"
    assert "from 4.16.0 to 5.3.0" in exp_plan.rationale


def test_supabase_approval_summary_annotates_coupled_bundle_for_remote_repo() -> None:
    """
    When UI reads /api/approvals/summary backed by Supabase for a remote owner/repo slug,
    _annotate_coupled_approvals recovers COUPLED_APPROVAL_BUNDLE_DETECTED & findings from the
    run snapshot so coupledPlanIds, sharedDependencies, and coupledReason populate cleanly.
    """
    from unittest.mock import MagicMock

    fake_store = MagicMock()
    fake_store.config.organization_slug = "demo-org"
    fake_store.count_pending_runs.return_value = 1
    fake_store.list_pending_summaries.return_value = [
        {
            "plan_id": "PLAN-EXP",
            "approval_request_id": "req-1",
            "repository_key": "vishal-lade/test-vulnflow-repo",
            "run_id": "RUN-supabase-1",
            "target_package": "npm:express",
            "current_version": "4.16.0",
            "target_version": "5.3.0",
            "action": "bump",
            "risk_tier": "review",
            "ecosystem": "npm",
            "created_at": "2026-12-18T10:00:00Z",
        },
        {
            "plan_id": "PLAN-CP",
            "approval_request_id": "req-2",
            "repository_key": "vishal-lade/test-vulnflow-repo",
            "run_id": "RUN-supabase-1",
            "target_package": "npm:cookie-parser",
            "current_version": "1.4.3",
            "target_version": "1.4.7",
            "action": "bump",
            "risk_tier": "review",
            "ecosystem": "npm",
            "created_at": "2026-12-18T10:00:00Z",
        },
    ]

    run_record = {
        "run_id": "RUN-supabase-1",
        "repo_path": "vishal-lade/test-vulnflow-repo",
        "evidence_snapshot": {
            "audit_events": [
                {
                    "event_type": "COUPLED_APPROVAL_BUNDLE_DETECTED",
                    "payload": {
                        "ecosystem": "npm",
                        "plan_ids": ["PLAN-EXP", "PLAN-CP"],
                        "packages": ["npm:express", "npm:cookie-parser"],
                        "shared_dependencies": ["cookie", "cookie-parser"],
                    },
                }
            ]
        },
    }

    with (
        patch("api.routes.approvals.SupabaseStore.from_env", return_value=fake_store),
        patch("api.routes.approvals.default_run_store.get_run", return_value=run_record),
    ):
        summary = get_approval_summary(repo_path="vishal-lade/test-vulnflow-repo")

    by_id = {p.id: p for p in summary.plans}
    assert by_id["PLAN-EXP"].coupled_plan_ids == ["PLAN-CP"]
    assert by_id["PLAN-EXP"].coupled_packages == ["npm:cookie-parser"]
    assert by_id["PLAN-EXP"].shared_dependencies == ["cookie", "cookie-parser"]
    assert by_id["PLAN-EXP"].coupled_reason is not None
    assert "npm:cookie-parser" in by_id["PLAN-EXP"].coupled_reason
    assert by_id["PLAN-CP"].coupled_plan_ids == ["PLAN-EXP"]


def test_version_matched_coupling_separates_unrelated_debug_versions(tmp_path: Path) -> None:
    """
    Reproduces 13-package hairball when debug@2.6.8 is root-vulnerable while express/morgan use
    debug@2.6.9, sequelize uses debug@3.2.7, and handlebars/mongoose use distinct async versions.
    Only packages pinning the same vulnerable version (express, body-parser, cookie-parser via
    cookie@0.3.1 & qs@6.5.1) stay bundled together.
    """
    from vulnflow.core.coupling import coupled_cluster_details

    (tmp_path / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "tight-coupling",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/express": {
                        "version": "4.16.0",
                        "dependencies": {"body-parser": "1.18.2", "cookie": "0.3.1", "debug": "2.6.9", "qs": "6.5.1"},
                    },
                    "node_modules/express/node_modules/debug": {"version": "2.6.9"},
                    "node_modules/body-parser": {
                        "version": "1.18.2",
                        "dependencies": {"debug": "2.6.9", "qs": "6.5.1"},
                    },
                    "node_modules/body-parser/node_modules/debug": {"version": "2.6.9"},
                    "node_modules/cookie-parser": {
                        "version": "1.4.3",
                        "dependencies": {"cookie": "0.3.1"},
                    },
                    "node_modules/morgan": {"version": "1.9.0", "dependencies": {"debug": "2.6.9"}},
                    "node_modules/morgan/node_modules/debug": {"version": "2.6.9"},
                    "node_modules/sequelize": {"version": "4.37.0", "dependencies": {"debug": "^3.1.0"}},
                    "node_modules/sequelize/node_modules/debug": {"version": "3.2.7"},
                    "node_modules/handlebars": {"version": "4.0.11", "dependencies": {"async": "^1.4.0"}},
                    "node_modules/mongoose": {"version": "5.0.0", "dependencies": {"async": "2.1.4"}},
                    "node_modules/mongoose/node_modules/async": {"version": "2.1.4"},
                    "node_modules/async": {"version": "1.5.2"},
                    "node_modules/debug": {"version": "2.6.8"},
                    "node_modules/cookie": {"version": "0.3.1"},
                    "node_modules/qs": {"version": "6.5.1"},
                },
            }
        ),
        encoding="utf-8",
    )

    findings = [
        Finding(id="F-COOKIE", type=FindingType.VULN, scanner="trivy", repo=str(tmp_path), package="npm:cookie", version="0.3.1", cve=["CVE-2024-47764"], severity=SeverityLevel.MEDIUM, location=LocationInfo(file_path="package-lock.json")),
        Finding(id="F-DEBUG", type=FindingType.VULN, scanner="trivy", repo=str(tmp_path), package="npm:debug", version="2.6.8", cve=["CVE-2017-20165"], severity=SeverityLevel.LOW, location=LocationInfo(file_path="package-lock.json")),
        Finding(id="F-SEQ", type=FindingType.VULN, scanner="trivy", repo=str(tmp_path), package="npm:sequelize", version="4.37.0", cve=["CVE-2019-10748"], severity=SeverityLevel.HIGH, location=LocationInfo(file_path="package-lock.json")),
        Finding(id="F-HB", type=FindingType.VULN, scanner="trivy", repo=str(tmp_path), package="npm:handlebars", version="4.0.11", cve=["CVE-2021-23369"], severity=SeverityLevel.HIGH, location=LocationInfo(file_path="package-lock.json")),
        Finding(id="F-MG", type=FindingType.VULN, scanner="trivy", repo=str(tmp_path), package="npm:mongoose", version="5.0.0", cve=["CVE-2023-3696"], severity=SeverityLevel.HIGH, location=LocationInfo(file_path="package-lock.json")),
        Finding(id="F-MOR", type=FindingType.VULN, scanner="trivy", repo=str(tmp_path), package="npm:morgan", version="1.9.0", cve=["CVE-2019-5413"], severity=SeverityLevel.MEDIUM, location=LocationInfo(file_path="package-lock.json")),
    ]
    plans = [
        RemediationPlan(id="P-EXP", root_cause_id="PKG-npm:express", finding_ids=["F-COOKIE"], action=RemediationAction.BUMP, target_package="npm:express", target_version="5.3.0"),
        RemediationPlan(id="P-BP", root_cause_id="PKG-npm:body-parser", finding_ids=[], action=RemediationAction.BUMP, target_package="npm:body-parser", target_version="2.4.0"),
        RemediationPlan(id="P-CP", root_cause_id="PKG-npm:cookie-parser", finding_ids=["F-COOKIE"], action=RemediationAction.BUMP, target_package="npm:cookie-parser", target_version="1.4.7"),
        RemediationPlan(id="P-DBG", root_cause_id="PKG-npm:debug", finding_ids=["F-DEBUG"], action=RemediationAction.BUMP, target_package="npm:debug", target_version="4.4.0"),
        RemediationPlan(id="P-MOR", root_cause_id="PKG-npm:morgan", finding_ids=["F-MOR"], action=RemediationAction.BUMP, target_package="npm:morgan", target_version="1.10.0"),
        RemediationPlan(id="P-SEQ", root_cause_id="PKG-npm:sequelize", finding_ids=["F-SEQ"], action=RemediationAction.BUMP, target_package="npm:sequelize", target_version="6.37.0"),
        RemediationPlan(id="P-HB", root_cause_id="PKG-npm:handlebars", finding_ids=["F-HB"], action=RemediationAction.BUMP, target_package="npm:handlebars", target_version="4.7.8"),
        RemediationPlan(id="P-MG", root_cause_id="PKG-npm:mongoose", finding_ids=["F-MG"], action=RemediationAction.BUMP, target_package="npm:mongoose", target_version="9.12.2"),
    ]

    details = coupled_cluster_details(plans, findings, tmp_path, default_ecosystem="npm")
    assert len(details) == 1
    bundled_pkgs = {p.target_package for p in details[0]["plans"]}
    assert bundled_pkgs == {"npm:express", "npm:body-parser", "npm:cookie-parser"}


def test_supabase_summary_deduplicates_overlapping_run_bundles() -> None:
    """Overlapping audit + finding clusters merge into one disjoint bundle instead of duplicate cards."""
    from unittest.mock import MagicMock

    fake_store = MagicMock()
    fake_store.config.organization_slug = "demo-org"
    fake_store.count_pending_runs.return_value = 1
    fake_store.list_pending_summaries.return_value = [
        {"plan_id": "P-A", "repository_key": "org/repo", "run_id": "RUN-1", "target_package": "npm:express", "action": "bump", "risk_tier": "review"},
        {"plan_id": "P-B", "repository_key": "org/repo", "run_id": "RUN-1", "target_package": "npm:body-parser", "action": "bump", "risk_tier": "review"},
        {"plan_id": "P-C", "repository_key": "org/repo", "run_id": "RUN-1", "target_package": "npm:cookie-parser", "action": "bump", "risk_tier": "review"},
    ]
    run_record = {
        "run_id": "RUN-1",
        "repo_path": "org/repo",
        "evidence_snapshot": {
            "findings": [
                {"id": "F-C", "type": "vuln", "scanner": "trivy", "repo": "org/repo", "package": "npm:cookie", "version": "0.3.1", "cve": ["CVE-2024-47764"]}
            ],
            "pending_approval_plans": [
                {"id": "P-A", "finding_ids": ["F-C"]},
                {"id": "P-B", "finding_ids": []},
                {"id": "P-C", "finding_ids": ["F-C"]},
            ],
            "audit_events": [
                {
                    "event_type": "COUPLED_APPROVAL_BUNDLE_DETECTED",
                    "payload": {"plan_ids": ["P-A", "P-B", "P-C"], "shared_dependencies": ["qs", "cookie"]},
                }
            ],
        },
    }

    with (
        patch("api.routes.approvals.SupabaseStore.from_env", return_value=fake_store),
        patch("api.routes.approvals.default_run_store.get_run", return_value=run_record),
    ):
        summary = get_approval_summary(repo_path="org/repo")

    sets = [frozenset([p.id, *p.coupled_plan_ids]) for p in summary.plans]
    assert len(set(sets)) == 1
    assert sets[0] == frozenset({"P-A", "P-B", "P-C"})
