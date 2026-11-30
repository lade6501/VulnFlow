"""
tests/unit/test_approval_lifecycle_stage2.py
Validates Stage 2 single-use approval lifecycle, GitHub PR sync, concurrency, and CLI reconcile.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import pytest

from api.routes.runs import get_run, list_runs
from vulnflow.cli import main as cli_main
from vulnflow.contracts.approval import ApprovalStatus
from vulnflow.contracts.remediation_plan import (
    PlanLifecycleStatus,
    PolicyResult,
    ReconcileOutcome,
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.mcp_servers import external as external_mcp
from vulnflow.mcp_servers.git_server import GitServer
from vulnflow.observability.audit_log import audit_logger
from vulnflow.orchestrator.approval import ApprovalGate
from vulnflow.orchestrator.graph import run_workflow
from vulnflow.orchestrator.identity import assign_plan_identity
from vulnflow.orchestrator.nodes import approve_node
from vulnflow.reporting.builder import build_run_report
from vulnflow.reporting.markdown import generate_markdown_report
from vulnflow.store.run_store import RunStore


def _run_git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout.strip()


def _init_repo_with_remote(tmp_path: Path) -> tuple[Path, Path, str]:
    work = tmp_path / "work"
    remote = tmp_path / "remote.git"
    work.mkdir()
    remote.mkdir()
    _run_git(remote, "init", "--bare")
    _run_git(work, "init", "-b", "main")
    _run_git(work, "config", "user.name", "Repo Maintainer")
    _run_git(work, "config", "user.email", "maintainer@example.com")
    (work / "package.json").write_text(
        json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}}, indent=2) + "\n",
        encoding="utf-8",
    )
    _run_git(work, "add", "package.json")
    _run_git(work, "commit", "-m", "initial")
    _run_git(work, "remote", "add", "origin", str(remote))
    _run_git(work, "push", "-u", "origin", "main")
    base_sha = _run_git(work, "rev-parse", "HEAD")
    return work, remote, base_sha


class FakeGitHubBridge:
    """In-memory fake GitHub bridge for Stage 2 PR lifecycle sync tests."""

    def __init__(self, remote_repo: Optional[Path] = None, default_sha: str = "base-sha") -> None:
        self.token = "fake-github-token"
        self.remote_repo = remote_repo
        self.default_branch_name = "main"
        self.default_sha = default_sha
        self.prs: List[Dict[str, Any]] = []
        self.next_pr_number = 42
        self.create_calls: List[Dict[str, Any]] = []

    def is_configured(self) -> bool:
        return True

    def get_default_branch(self, owner: str, repo: str) -> Dict[str, Any]:
        del owner, repo
        sha = self.default_sha
        if self.remote_repo and self.remote_repo.exists():
            res = subprocess.run(
                ["git", "rev-parse", f"refs/heads/{self.default_branch_name}"],
                cwd=str(self.remote_repo),
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0:
                sha = res.stdout.strip()
        return {"name": self.default_branch_name, "sha": sha}

    def get_branch(self, owner: str, repo: str, branch: str) -> Optional[Dict[str, Any]]:
        del owner, repo
        if self.remote_repo and self.remote_repo.exists():
            res = subprocess.run(
                ["git", "rev-parse", "--verify", f"refs/heads/{branch}"],
                cwd=str(self.remote_repo),
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0:
                return {"name": branch, "sha": res.stdout.strip(), "protected": False}
        return None

    def list_branch_commits(
        self, owner: str, repo: str, branch: str, base_branch: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        del owner, repo
        if self.remote_repo and self.remote_repo.exists():
            base = base_branch or self.default_branch_name
            res = subprocess.run(
                ["git", "log", f"refs/heads/{base}..refs/heads/{branch}", "--format=%H|%an|%ae"],
                cwd=str(self.remote_repo),
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                commits = []
                for line in res.stdout.strip().splitlines():
                    sha, name, email = line.split("|", 2)
                    commits.append({"sha": sha, "author_name": name, "author_email": email})
                return commits
        return []

    def list_pull_requests(
        self, owner: str, repo: str, *, head: Optional[str] = None, state: str = "all"
    ) -> List[Dict[str, Any]]:
        del owner, repo
        head_ref = head.split(":", 1)[1] if head and ":" in head else head
        results = []
        for pr in self.prs:
            if head_ref and pr.get("head_ref") != head_ref:
                continue
            if state != "all" and pr.get("state") != state:
                continue
            results.append(dict(pr))
        return results

    def get_pull_request(self, owner: str, repo: str, pr_number: int) -> Optional[Dict[str, Any]]:
        del owner, repo
        for pr in self.prs:
            if pr.get("pr_number") == pr_number:
                return dict(pr)
        return None

    def create_pull_request(
        self,
        owner: str,
        repo: str,
        title: str,
        head: str,
        base: str = "main",
        body: str = "",
    ) -> Dict[str, Any]:
        self.create_calls.append({"owner": owner, "repo": repo, "title": title, "head": head, "body": body})
        num = self.next_pr_number
        self.next_pr_number += 1
        head_info = self.get_branch(owner, repo, head) or {}
        base_info = self.get_default_branch(owner, repo)
        pr_record = {
            "pr_number": num,
            "pr_url": f"https://github.com/{owner}/{repo}/pull/{num}",
            "state": "open",
            "merged": False,
            "merged_at": None,
            "merge_commit_sha": None,
            "closed_at": None,
            "updated_at": datetime.now(UTC).isoformat(),
            "created_at": datetime.now(UTC).isoformat(),
            "title": title,
            "body": body,
            "head_ref": head,
            "head_sha": head_info.get("sha"),
            "base_ref": base,
            "base_sha": base_info.get("sha"),
        }
        self.prs.append(pr_record)
        return {
            "status": "opened",
            "pr_url": pr_record["pr_url"],
            "pr_number": num,
            "provider": "fake-github",
        }


def _make_review_plan(
    repo: Path,
    *,
    plan_id: str = "PLAN-1",
    target_version: str = "4.17.21",
    finding_ids: Optional[List[str]] = None,
) -> RemediationPlan:
    plan = RemediationPlan(
        id=plan_id,
        finding_ids=finding_ids or ["FND-1"],
        root_cause_id="PKG-npm:lodash",
        target_package="npm:lodash",
        target_version=target_version,
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
        policy_result=PolicyResult(status="unknown", rule_matched="unknown_package:require_approval"),
        evidence=[{"cve": "CVE-2020-8203"}],
    )
    assign_plan_identity(plan, repo_id="acme/demo")
    return plan


def _seed_approved_pr_gate(
    tmp_path: Path,
    *,
    pr_number: int = 42,
    plan_id: str = "PLAN-1",
    expires_at: Optional[datetime] = None,
) -> tuple[ApprovalGate, RemediationPlan, VulnFlowState]:
    gate = ApprovalGate(persistence_file=tmp_path / ".vulnflow" / "approvals.json")
    plan = _make_review_plan(tmp_path, plan_id=plan_id)
    state = VulnFlowState(run_id="RUN-seed", repo_path=str(tmp_path), ecosystem="npm", plans=[plan])
    res = gate.resolve_plan(state, plan)
    assert res["status"] == "pending"
    assert gate.record_decision(plan.id, approved=True, reviewer="alice@corp.internal", repo_path=str(tmp_path))
    gate.record_applied_pr(
        state,
        plan,
        pr_number,
        f"https://github.com/acme/demo/pull/{pr_number}",
        repo_path=str(tmp_path),
    )
    if expires_at is not None:
        req_id = res["approval_request_id"]
        gate._requests[req_id]["expires_at"] = expires_at.isoformat()
        gate._save_persisted(str(tmp_path))
    return gate, plan, state


def test_merged_pr_sync_marks_approval_consumed_and_plan_merged(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    gate, plan, state = _seed_approved_pr_gate(work, pr_number=42)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)
    bridge.prs.append(
        {
            "pr_number": 42,
            "pr_url": "https://github.com/acme/demo/pull/42",
            "state": "closed",
            "merged": True,
            "merged_at": datetime.now(UTC).isoformat(),
            "merge_commit_sha": "deadbeef1234",
            "head_ref": plan.branch_name,
        }
    )
    git_srv = GitServer()

    with (
        patch.object(external_mcp, "github_mcp_bridge", bridge),
        patch("vulnflow.orchestrator.approval.git_server", git_srv),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
    ):
        summary = gate.sync_approvals_with_github(repo_path=str(work), state=state)

    assert summary["consumed"] == 1
    assert summary["voided"] == 0
    req = next(iter(gate._requests.values()))
    assert req["status"] == ApprovalStatus.CONSUMED.value
    assert req["merged_sha"] == "deadbeef1234"
    assert req["consumed_at"] is not None
    assert plan.lifecycle_status == PlanLifecycleStatus.MERGED.value
    consumed_audits = [e for e in state.audit_events if e["event_type"] == "APPROVAL_CONSUMED"]
    assert len(consumed_audits) == 1
    payload = consumed_audits[0]["payload"]
    assert payload["approval_id"] == req["approval_request_id"]
    assert payload["plan_key"] == plan.plan_key
    assert payload["fingerprint"] == plan.fingerprint
    assert payload["pr_number"] == 42
    assert payload["old_status"] == "approved"
    assert payload["new_status"] == "consumed"
    assert gate.is_approved(plan.id, repo_path=str(work)) is False


def test_merged_pr_with_finding_still_present_creates_new_pending_and_failed_verify(
    tmp_path: Path,
) -> None:
    from vulnflow.orchestrator.nodes import (
        dedupe_node,
        ingest_node,
        plan_node,
        policy_node,
        rootcause_node,
    )

    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    gate = ApprovalGate(persistence_file=work / ".vulnflow" / "approvals.json")
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)
    git_srv = GitServer()

    baseline = Path(__file__).resolve().parents[2] / "data/fixtures/sample_trivy_report.json"

    # Generate the exact plan using the real pipeline stages so fingerprint matches across environments.
    seed_state = VulnFlowState(
        run_id="RUN-old",
        repo_path=str(work),
        report_path=str(baseline),
        scanner="trivy",
        mode="pr",
        ecosystem="npm",
    )
    with patch("vulnflow.agents.planner.default_planner_agent.enable_llm", False):
        for fn in (ingest_node, dedupe_node, rootcause_node, policy_node, plan_node):
            seed_state = fn(seed_state)
    plan = seed_state.plans[0]
    assign_plan_identity(plan, repo_id="acme/demo")
    claimed = gate.resolve_plan(seed_state, plan)
    old_req_id = claimed["approval_request_id"]
    gate.record_decision(plan.id, approved=True, reviewer="alice@corp.internal", repo_path=str(work))
    gate.record_applied_pr(seed_state, plan, 55, "https://github.com/acme/demo/pull/55", repo_path=str(work))

    bridge.prs.append(
        {
            "pr_number": 55,
            "pr_url": "https://github.com/acme/demo/pull/55",
            "state": "closed",
            "merged": True,
            "merged_at": datetime.now(UTC).isoformat(),
            "merge_commit_sha": "merged55sha",
            "head_ref": plan.branch_name,
            "body": f"<!-- vulnflow:plan_key={plan.plan_key};fingerprint={plan.fingerprint};run=RUN-old -->",
        }
    )

    state = VulnFlowState(
        run_id="RUN-new",
        repo_path=str(work),
        report_path=str(baseline),
        scanner="trivy",
        mode="pr",
        ecosystem="npm",
    )
    with (
        patch.object(external_mcp, "github_mcp_bridge", bridge),
        patch("vulnflow.orchestrator.approval.global_approval_gate", gate),
        patch("vulnflow.orchestrator.reconcile.global_approval_gate", gate),
        patch("vulnflow.orchestrator.nodes.global_approval_gate", gate),
        patch("vulnflow.orchestrator.approval.git_server", git_srv),
        patch("vulnflow.orchestrator.reconcile.git_server", git_srv),
        patch("vulnflow.orchestrator.nodes.git_server", git_srv),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
        patch("vulnflow.agents.planner.default_planner_agent.enable_llm", False),
    ):
        result = run_workflow(state)

    assert result.reconcile_outcome == ReconcileOutcome.FAILED_VERIFY.value
    assert result.terminal_status == "failed_verification"
    assert result.exit_code == 30
    assert result.patches == []
    assert result.pull_requests == []
    assert gate._requests[old_req_id]["status"] == ApprovalStatus.CONSUMED.value
    # A brand new pending approval request was created for the retry attempt.
    assert len(gate._requests) == 2
    new_req = next(r for rid, r in gate._requests.items() if rid != old_req_id)
    assert new_req["status"] == ApprovalStatus.PENDING.value

    report = build_run_report(result)
    assert report.root_causes[0].fix_status_note == "previous fix merged but finding persists"
    md = generate_markdown_report(report)
    assert "previous fix merged but finding persists" in md


def test_closed_unmerged_pr_sync_voids_approval_and_respects_cooldown(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    gate, plan, state = _seed_approved_pr_gate(work, pr_number=43)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)
    bridge.prs.append(
        {
            "pr_number": 43,
            "pr_url": "https://github.com/acme/demo/pull/43",
            "state": "closed",
            "merged": False,
            "merged_at": None,
            "closed_at": datetime.now(UTC).isoformat(),
            "head_ref": plan.branch_name,
        }
    )
    git_srv = GitServer()

    with (
        patch.object(external_mcp, "github_mcp_bridge", bridge),
        patch("vulnflow.orchestrator.approval.git_server", git_srv),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
    ):
        summary = gate.sync_approvals_with_github(repo_path=str(work), state=state)

    assert summary["voided"] == 1
    req = next(iter(gate._requests.values()))
    assert req["status"] == ApprovalStatus.VOID.value
    assert req["void_reason"] == "pr_closed_unmerged"
    assert req["rejected_cooldown_until"] is not None
    assert plan.lifecycle_status == PlanLifecycleStatus.CLOSED_REJECTED.value
    assert any(e["event_type"] == "APPROVAL_VOIDED" for e in state.audit_events)
    assert gate.is_approved(plan.id, repo_path=str(work)) is False


def test_open_pr_sync_leaves_approval_untouched(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    gate, plan, state = _seed_approved_pr_gate(work, pr_number=44)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)
    bridge.prs.append(
        {
            "pr_number": 44,
            "pr_url": "https://github.com/acme/demo/pull/44",
            "state": "open",
            "merged": False,
            "head_ref": plan.branch_name,
        }
    )
    git_srv = GitServer()

    with (
        patch.object(external_mcp, "github_mcp_bridge", bridge),
        patch("vulnflow.orchestrator.approval.git_server", git_srv),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
    ):
        summary = gate.sync_approvals_with_github(repo_path=str(work), state=state)

    assert summary["open"] == 1
    assert summary["consumed"] == 0
    assert summary["voided"] == 0
    req = next(iter(gate._requests.values()))
    assert req["status"] == ApprovalStatus.APPROVED.value
    assert gate.is_approved(plan.id, repo_path=str(work)) is True


def test_concurrent_syncs_of_same_merge_emit_exactly_one_transition_and_audit(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    gate, plan, _ = _seed_approved_pr_gate(work, pr_number=45)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)
    bridge.prs.append(
        {
            "pr_number": 45,
            "pr_url": "https://github.com/acme/demo/pull/45",
            "state": "closed",
            "merged": True,
            "merged_at": datetime.now(UTC).isoformat(),
            "merge_commit_sha": "concurrentsha",
            "head_ref": plan.branch_name,
        }
    )
    git_srv = GitServer()
    barrier = threading.Barrier(2)

    orig_pr_get = git_srv.pr_get

    def synchronized_pr_get(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        res = orig_pr_get(*args, **kwargs)
        barrier.wait(timeout=5)
        time.sleep(0.02)
        return res

    before_count = len(audit_logger.get_events("RUN-concurrent-sync"))
    with (
        patch.object(external_mcp, "github_mcp_bridge", bridge),
        patch("vulnflow.orchestrator.approval.git_server", git_srv),
        patch.object(git_srv, "pr_get", side_effect=synchronized_pr_get),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        f1 = pool.submit(
            gate.sync_approvals_with_github,
            repo_path=str(work),
            run_id="RUN-concurrent-sync",
        )
        f2 = pool.submit(
            gate.sync_approvals_with_github,
            repo_path=str(work),
            run_id="RUN-concurrent-sync",
        )
        r1 = f1.result(timeout=5)
        r2 = f2.result(timeout=5)

    assert r1["consumed"] + r2["consumed"] == 1
    consumed_events = [
        e
        for e in audit_logger.get_events("RUN-concurrent-sync")[before_count:]
        if e.event_type == "APPROVAL_CONSUMED"
    ]
    assert len(consumed_events) == 1


def test_expired_approval_not_reused_and_marked_expired(tmp_path: Path) -> None:
    work, _, _ = _init_repo_with_remote(tmp_path)
    past = datetime.now(UTC) - timedelta(days=1)
    gate, old_plan, _ = _seed_approved_pr_gate(work, pr_number=46, expires_at=past)
    old_req_id = next(iter(gate._requests.keys()))

    new_plan = _make_review_plan(work, plan_id="PLAN-2")
    new_state = VulnFlowState(run_id="RUN-new", repo_path=str(work), ecosystem="npm", plans=[new_plan])
    claimed = gate.resolve_plan(new_state, new_plan)

    assert gate._requests[old_req_id]["status"] == ApprovalStatus.EXPIRED.value
    assert claimed["approval_request_id"] != old_req_id
    assert claimed["status"] == ApprovalStatus.PENDING.value
    assert claimed["reused"] is False
    assert any(e["event_type"] == "APPROVAL_EXPIRED" for e in new_state.audit_events)


@pytest.mark.parametrize("terminal_status", ["consumed", "void", "expired", "superseded"])
def test_claim_never_reuses_terminal_approval_statuses(tmp_path: Path, terminal_status: str) -> None:
    work, _, _ = _init_repo_with_remote(tmp_path)
    gate, _, _ = _seed_approved_pr_gate(work, pr_number=47)
    old_req_id = next(iter(gate._requests.keys()))
    gate.transition_status(
        approval_id=old_req_id,
        expected_old_status="approved",
        new_status=terminal_status,
        repo_path=str(work),
    )

    new_plan = _make_review_plan(work, plan_id="PLAN-next")
    new_state = VulnFlowState(run_id="RUN-next", repo_path=str(work), ecosystem="npm", plans=[new_plan])
    claimed = gate.resolve_plan(new_state, new_plan)

    assert claimed["approval_request_id"] != old_req_id
    assert claimed["status"] == ApprovalStatus.PENDING.value
    assert claimed["reused"] is False


def test_changed_fingerprint_supersedes_old_approval_and_creates_pending(tmp_path: Path) -> None:
    work, _, _ = _init_repo_with_remote(tmp_path)
    gate, _, _ = _seed_approved_pr_gate(work, pr_number=48)
    old_req_id = next(iter(gate._requests.keys()))

    changed_plan = _make_review_plan(work, plan_id="PLAN-changed", target_version="4.17.22")
    state = VulnFlowState(run_id="RUN-changed", repo_path=str(work), ecosystem="npm", plans=[changed_plan])
    claimed = gate.resolve_plan(state, changed_plan)

    assert gate._requests[old_req_id]["status"] == ApprovalStatus.SUPERSEDED.value
    assert claimed["approval_request_id"] != old_req_id
    assert claimed["status"] == ApprovalStatus.PENDING.value
    assert claimed["reused"] is False
    assert any(e["event_type"] == "APPROVAL_SUPERSEDED" for e in state.audit_events)


def test_approved_plan_with_open_pr_does_not_repatch(tmp_path: Path) -> None:
    work, _, _ = _init_repo_with_remote(tmp_path)
    gate, plan, _ = _seed_approved_pr_gate(work, pr_number=49)
    state = VulnFlowState(run_id="RUN-open-pr", repo_path=str(work), ecosystem="npm", plans=[plan])

    with patch("vulnflow.orchestrator.nodes.global_approval_gate", gate):
        out = approve_node(state)

    assert out.approved_plans == []
    assert plan.reconcile_outcome == ReconcileOutcome.UNCHANGED.value
    assert plan.lifecycle_status == PlanLifecycleStatus.PR_OPEN.value


def test_cli_reconcile_makes_no_scan_patch_or_push_calls(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    gate, plan, _ = _seed_approved_pr_gate(work, pr_number=50)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)
    bridge.prs.append(
        {
            "pr_number": 50,
            "pr_url": "https://github.com/acme/demo/pull/50",
            "state": "closed",
            "merged": True,
            "merged_at": datetime.now(UTC).isoformat(),
            "merge_commit_sha": "cli50sha",
            "head_ref": plan.branch_name,
        }
    )
    git_srv = GitServer()

    with (
        patch("vulnflow.orchestrator.approval.global_approval_gate", gate),
        patch.object(external_mcp, "github_mcp_bridge", bridge),
        patch("vulnflow.orchestrator.approval.git_server", git_srv),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
        patch("vulnflow.mcp_servers.scan_server.scan_server.scan_verify", side_effect=AssertionError("no scan")),
        patch("vulnflow.mcp_servers.git_server.git_server.git_patch", side_effect=AssertionError("no patch")),
        patch("vulnflow.mcp_servers.git_server.git_server.pr_create", side_effect=AssertionError("no push/pr")),
    ):
        rc = cli_main(["reconcile", "--repo", str(work), "--repo-slug", "acme/demo", "--json"])

    assert rc == 0
    req = next(iter(gate._requests.values()))
    assert req["status"] == ApprovalStatus.CONSUMED.value
    assert req["merged_sha"] == "cli50sha"


def test_run_store_and_api_response_include_plan_lifecycle(tmp_path: Path) -> None:
    store = RunStore(base_dir=str(tmp_path / "runs"))
    plan = _make_review_plan(tmp_path, plan_id="PLAN-api")
    plan.lifecycle_status = PlanLifecycleStatus.PR_OPEN.value
    plan.reconcile_outcome = ReconcileOutcome.UNCHANGED.value
    plan.existing_pr_number = 77
    state = VulnFlowState(
        run_id="RUN-api-lifecycle",
        repo_path=str(tmp_path),
        plans=[plan],
        reconcile_outcome=ReconcileOutcome.UNCHANGED.value,
        reconcile_outcomes={plan.id: ReconcileOutcome.UNCHANGED.value},
    )
    store.save_run(state)

    with patch("api.routes.runs.default_run_store", store):
        fetched = get_run("RUN-api-lifecycle")
        listed = list_runs(limit=10)

    assert fetched is not None
    assert fetched["plan_lifecycles"] == {"PLAN-api": "pr_open"}
    assert fetched["plans"][0]["lifecycle_status"] == "pr_open"
    assert fetched["reconcile_outcome"] == "unchanged"
    assert listed[0]["plan_lifecycles"] == {"PLAN-api": "pr_open"}


def test_approved_exception_plan_records_ticket_and_skips_verify_failure(tmp_path: Path) -> None:
    """Approving an exception plan must not fail verification with exit code 30."""
    from vulnflow.contracts.remediation_plan import RemediationAction
    from vulnflow.orchestrator.graph import VulnFlowWorkflow
    from vulnflow.orchestrator.nodes import approve_node
    from vulnflow.orchestrator.routing import route_after_approve

    work, _remote, _base_sha = _init_repo_with_remote(tmp_path)
    gate = ApprovalGate(persistence_file=work / ".vulnflow" / "approvals.json")

    exc_plan = RemediationPlan(
        id="PLAN-EXC-1",
        finding_ids=["FND-EXC-1"],
        root_cause_id="PKG-npm:cookie-parser",
        action=RemediationAction.EXCEPTION,
        target_version=None,
        target_package="npm:cookie-parser",
        policy_result=PolicyResult(status="unknown", reason="Requires human authorization"),
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
        rationale="No upstream fix exists.",
    )
    pending_plan = _make_review_plan(tmp_path, plan_id="PLAN-PENDING-1")

    state = VulnFlowState(
        run_id="RUN-EXC-PAUSE",
        repo_path=str(work),
        mode="pr",
        ecosystem="npm",
        plans=[exc_plan, pending_plan],
        terminal_status="pending_approval",
        exit_code=10,
    )
    with patch("vulnflow.orchestrator.nodes.global_approval_gate", gate):
        gate.resolve_plan(state, exc_plan)
        gate.resolve_plan(state, pending_plan)
        gate.record_decision(exc_plan.id, True, reviewer="sec", repo_path=str(work))
        res_paused = approve_node(state)

    assert res_paused.exception_ticket is not None
    assert res_paused.terminal_status == "pending_approval"
    assert res_paused.exit_code == 10
    assert route_after_approve(res_paused) == "pause"

    # When only approved exception plan(s) remain, workflow completes cleanly without exit 30.
    solo_gate = ApprovalGate(persistence_file=tmp_path / "solo_approvals.json")
    solo_state = VulnFlowState(
        run_id="RUN-EXC-ONLY",
        repo_path=str(work),
        mode="pr",
        ecosystem="npm",
        plans=[
            RemediationPlan(
                id="PLAN-EXC-SOLO",
                finding_ids=["FND-EXC-1"],
                root_cause_id="PKG-npm:cookie-parser",
                action=RemediationAction.EXCEPTION,
                target_version=None,
                target_package="npm:cookie-parser",
                policy_result=PolicyResult(status="unknown", reason="Requires human authorization"),
                risk_tier=RiskTier.REVIEW,
                requires_approval=True,
                rationale="No upstream fix exists.",
            )
        ],
        terminal_status="pending_approval",
        exit_code=10,
    )
    with patch("vulnflow.orchestrator.nodes.global_approval_gate", solo_gate):
        solo_gate.resolve_plan(solo_state, solo_state.plans[0])
        solo_gate.record_decision("PLAN-EXC-SOLO", True, reviewer="sec", repo_path=str(work))
        res_done = VulnFlowWorkflow().execute(solo_state)

    assert res_done.terminal_status == "completed"
    assert res_done.exit_code == 0
    assert res_done.exception_ticket is not None
    assert any(e.get("event_type") == "EXCEPTION_ACKNOWLEDGED" for e in res_done.audit_events)
    assert any(e.get("event_type") == "RUN_COMPLETED" for e in res_done.audit_events)
