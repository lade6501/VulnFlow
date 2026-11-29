"""
tests/unit/test_reconcile_stage1.py
Validates Stage 1 cross-run PR reconciliation, idempotent pr_create, and safe lease pushes.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
import urllib.error
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import pytest

from vulnflow.adapters.input.trivy import TrivyAdapter
from vulnflow.contracts.remediation_plan import (
    PolicyResult,
    ReconcileOutcome,
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.mcp_servers import external as external_mcp
from vulnflow.mcp_servers.external import GitHubMCPBridge
from vulnflow.mcp_servers.git_server import GitServer
from vulnflow.orchestrator.graph import run_workflow
from vulnflow.orchestrator.identity import (
    assign_plan_identity,
    build_pr_marker,
    compute_plan_fingerprint,
    compute_plan_key,
    derive_branch_name,
    parse_pr_marker,
    parse_pr_markers,
)
from vulnflow.reporting.builder import build_run_report
from vulnflow.reporting.markdown import generate_markdown_report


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
    """In-memory fake GitHub bridge backed by a local bare remote repository."""

    def __init__(self, remote_repo: Optional[Path] = None, default_sha: str = "base-sha") -> None:
        self.token = "fake-github-token"
        self.remote_repo = remote_repo
        self.default_branch_name = "main"
        self.default_sha = default_sha
        self.prs: List[Dict[str, Any]] = []
        self.remote_branches: Dict[str, str] = {}
        self.branch_commits: Dict[str, List[Dict[str, Any]]] = {}
        self.create_calls: List[Dict[str, Any]] = []
        self.update_calls: List[Dict[str, Any]] = []
        self.next_pr_number = 10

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
        if branch in self.remote_branches:
            return {"name": branch, "sha": self.remote_branches[branch], "protected": False}
        return None

    def list_branch_commits(
        self, owner: str, repo: str, branch: str, base_branch: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        del owner, repo
        if branch in self.branch_commits:
            return list(self.branch_commits[branch])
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

    def update_pull_request(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        title: Optional[str] = None,
        body: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        self.update_calls.append({"pr_number": pr_number, "title": title, "body": body})
        for pr in self.prs:
            if pr.get("pr_number") == pr_number:
                if title is not None:
                    pr["title"] = title
                if body is not None:
                    pr["body"] = body
                head_info = self.get_branch(owner, repo, str(pr.get("head_ref") or "")) or {}
                pr["head_sha"] = head_info.get("sha") or pr.get("head_sha")
                pr["updated_at"] = datetime.now(UTC).isoformat()
                return {
                    "status": "opened",
                    "updated": True,
                    "pr_url": pr["pr_url"],
                    "pr_number": pr_number,
                    "title": pr["title"],
                    "provider": "fake-github",
                }
        return None


def _run_lodash_workflow(
    work: Path,
    fake_bridge: FakeGitHubBridge,
    *,
    report_path: Path | None = None,
    run_id: str = "RUN-stage1-1",
    now: Optional[datetime] = None,
) -> tuple[VulnFlowState, Dict[str, int]]:
    baseline = report_path or (
        Path(__file__).resolve().parents[2] / "data/fixtures/sample_trivy_report.json"
    )
    initial_findings = TrivyAdapter().parse_file(str(baseline), repo=str(work))
    counts = {"build": 0, "scan": 0}

    def fake_build(repo: str, branch: str, ecosystem: str) -> Dict[str, Any]:
        del ecosystem
        counts["build"] += 1
        return {
            "branch": branch,
            "revision": _run_git(Path(repo), "rev-parse", branch),
            "build_clean": True,
            "passed": True,
            "exit_code": 0,
        }

    def fake_scan(*, repo: str, scanner: str, branch: str, finding_types: List[str]) -> Dict[str, Any]:
        del scanner, finding_types
        counts["scan"] += 1
        rev = _run_git(Path(repo), "rev-parse", branch)
        if rev == fake_bridge.get_default_branch("acme", "demo")["sha"]:
            return {
                "executed": True,
                "complete": True,
                "revision": rev,
                "findings": [f.to_dict() for f in initial_findings],
            }
        return {
            "executed": True,
            "complete": True,
            "revision": rev,
            "findings": [],
            "dependencies": [{"package": "npm:lodash", "version": "4.17.21", "ecosystem": "npm"}],
        }

    git_srv = GitServer()
    state = VulnFlowState(
        run_id=run_id,
        repo_path=str(work),
        report_path=str(baseline),
        scanner="trivy",
        mode="pr",
        ecosystem="npm",
    )
    with (
        patch.object(external_mcp, "github_mcp_bridge", fake_bridge),
        patch("vulnflow.orchestrator.nodes.git_server", git_srv),
        patch("vulnflow.orchestrator.reconcile.git_server", git_srv),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
        patch("vulnflow.agents.planner.default_planner_agent.enable_llm", False),
        patch("vulnflow.orchestrator.nodes.build_server.build_test", side_effect=fake_build),
        patch("vulnflow.agents.verifier.scan_server.scan_verify", side_effect=fake_scan),
        patch("vulnflow.orchestrator.nodes.registry_check", return_value={"confirmed": True}),
    ):
        if now is not None:
            from vulnflow.orchestrator import reconcile as rec_mod

            orig_reconcile = rec_mod.reconcile_node
            with patch(
                "vulnflow.orchestrator.graph.reconcile_node",
                side_effect=lambda s: orig_reconcile(s, now=now),
            ):
                result = run_workflow(state)
        else:
            result = run_workflow(state)
    return result, counts


def test_marker_build_and_parse_round_trip() -> None:
    key = "a" * 64
    fp = "b" * 64
    marker = build_pr_marker(key, fp, "RUN-1234abcd")
    assert marker == f"<!-- vulnflow:plan_key={key};fingerprint={fp};run=RUN-1234abcd -->"

    parsed = parse_pr_marker(f"Some PR description\n\n{marker}\n")
    assert parsed == {"plan_key": key, "fingerprint": fp, "run": "RUN-1234abcd"}
    assert parse_pr_marker("Body with no marker") is None
    assert parse_pr_markers(f"{marker}\n{build_pr_marker('c'*64, 'd'*64, 'RUN-2')}") == [
        {"plan_key": key, "fingerprint": fp, "run": "RUN-1234abcd"},
        {"plan_key": "c" * 64, "fingerprint": "d" * 64, "run": "RUN-2"},
    ]


def test_same_plan_run_twice_skips_patch_push_and_pr(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)

    first, counts1 = _run_lodash_workflow(work, bridge, run_id="RUN-first")
    assert first.exit_code == 0
    assert first.reconcile_outcome == ReconcileOutcome.CREATED.value
    assert len(bridge.create_calls) == 1
    assert counts1["build"] == 1

    second, counts2 = _run_lodash_workflow(work, bridge, run_id="RUN-second")
    assert second.exit_code == 0
    assert second.terminal_status == "completed"
    assert second.reconcile_outcome == ReconcileOutcome.UNCHANGED.value
    assert second.patches == []
    assert second.pull_requests == []
    assert counts2["build"] == 0
    assert counts2["scan"] == 0
    assert len(bridge.create_calls) == 1
    assert len(bridge.update_calls) == 0

    report = build_run_report(second)
    assert report.header.reconcile_outcome == "unchanged"
    assert report.root_causes[0].fix_status_note == "fix in progress (PR #10)"
    assert report.residual_risk.unverified_remediation == ()
    md = generate_markdown_report(report)
    assert "fix in progress (PR #10)" in md


def test_open_pr_with_different_fingerprint_updates_with_force_with_lease(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)

    first, _ = _run_lodash_workflow(work, bridge, run_id="RUN-first")
    assert first.exit_code == 0
    assert len(bridge.prs) == 1
    old_pr_num = bridge.prs[0]["pr_number"]
    old_head_sha = bridge.prs[0]["head_sha"]

    # Simulate stale fingerprint on the open PR while commits remain bot-authored.
    bridge.prs[0]["body"] = bridge.prs[0]["body"].replace(
        first.plans[0].fingerprint or "", "f" * 64
    )

    pushed_cmds: List[List[str]] = []
    orig_subprocess_run = subprocess.run

    def spy_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(cmd, list) and "push" in cmd:
            pushed_cmds.append(list(cmd))
        return orig_subprocess_run(cmd, *args, **kwargs)

    with patch("vulnflow.mcp_servers.git_server.subprocess.run", side_effect=spy_run):
        second, _ = _run_lodash_workflow(work, bridge, run_id="RUN-second")

    assert second.exit_code == 0
    assert second.reconcile_outcome == ReconcileOutcome.UPDATED.value
    assert len(bridge.prs) == 1
    assert len(bridge.create_calls) == 1
    assert len(bridge.update_calls) == 1
    assert bridge.update_calls[0]["pr_number"] == old_pr_num
    assert pushed_cmds, "Expected git push for updated branch"
    assert any(
        arg.startswith("--force-with-lease=") and old_head_sha in arg
        for arg in pushed_cmds[0]
    )


def test_merged_pr_with_finding_still_present_returns_failed_verify(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)

    first, _ = _run_lodash_workflow(work, bridge, run_id="RUN-first")
    assert first.exit_code == 0

    bridge.prs[0]["state"] = "closed"
    bridge.prs[0]["merged"] = True
    bridge.prs[0]["merged_at"] = datetime.now(UTC).isoformat()
    bridge.prs[0]["merge_commit_sha"] = "merged123"

    second, counts2 = _run_lodash_workflow(work, bridge, run_id="RUN-second")
    assert second.reconcile_outcome == ReconcileOutcome.FAILED_VERIFY.value
    assert second.terminal_status == "failed_verification"
    assert second.exit_code == 30
    assert second.patches == []
    assert second.pull_requests == []
    assert counts2["build"] == 0
    assert len(bridge.create_calls) == 1
    assert any(e["event_type"] == "RECONCILE_FAILED_VERIFY" for e in second.audit_events)


def test_closed_unmerged_pr_respects_cooldown_and_resumes_after_or_on_fp_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)

    first, _ = _run_lodash_workflow(work, bridge, run_id="RUN-first")
    assert first.exit_code == 0

    closed_time = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
    bridge.prs[0]["state"] = "closed"
    bridge.prs[0]["merged"] = False
    bridge.prs[0]["closed_at"] = closed_time.isoformat()

    # Within 7-day cooldown -> skipped_rejected
    within_cooldown = closed_time + timedelta(days=2)
    second, _ = _run_lodash_workflow(work, bridge, run_id="RUN-cooldown", now=within_cooldown)
    assert second.reconcile_outcome == ReconcileOutcome.SKIPPED_REJECTED.value
    assert second.exit_code == 0
    assert len(bridge.create_calls) == 1

    # Past 7-day cooldown -> proceeds (resumed on existing bot branch and opens PR)
    after_cooldown = closed_time + timedelta(days=8)
    third, _ = _run_lodash_workflow(work, bridge, run_id="RUN-after-cooldown", now=after_cooldown)
    assert third.reconcile_outcome == ReconcileOutcome.RESUMED.value
    assert third.exit_code == 0
    assert len(bridge.create_calls) == 2

    # Fingerprint change inside cooldown also proceeds immediately
    monkeypatch.setenv("VULNFLOW_REJECTED_COOLDOWN_DAYS", "7")
    bridge.prs[-1]["state"] = "closed"
    bridge.prs[-1]["merged"] = False
    bridge.prs[-1]["closed_at"] = closed_time.isoformat()
    bridge.prs[-1]["body"] = bridge.prs[-1]["body"].replace(
        third.plans[0].fingerprint or "", "0" * 64
    )
    fourth, _ = _run_lodash_workflow(work, bridge, run_id="RUN-fp-changed", now=within_cooldown)
    assert fourth.reconcile_outcome == ReconcileOutcome.RESUMED.value
    assert fourth.exit_code == 0
    assert len(bridge.create_calls) == 3


def test_bot_branch_without_pr_resumes_and_opens_pr(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)

    plan_key = compute_plan_key("acme/demo", "PKG-npm:lodash", RemediationAction.BUMP)
    branch = derive_branch_name(plan_key, "PKG-npm:lodash")
    _run_git(work, "checkout", "-b", branch)
    _run_git(work, "config", "user.name", "VulnFlow Bot")
    _run_git(work, "config", "user.email", "bot@vulnflow.dev")
    (work / "package.json").write_text(
        json.dumps({"name": "demo", "version": "1.0.0", "dependencies": {"lodash": "4.17.21"}}, indent=2) + "\n",
        encoding="utf-8",
    )
    _run_git(work, "add", "package.json")
    _run_git(work, "commit", "-m", "bot pre-existing fix")
    _run_git(work, "push", "-u", "origin", branch)
    _run_git(work, "checkout", "main")

    res, _ = _run_lodash_workflow(work, bridge, run_id="RUN-resume")
    assert res.reconcile_outcome == ReconcileOutcome.RESUMED.value
    assert res.exit_code == 0
    assert len(bridge.create_calls) == 1
    assert len(res.pull_requests) == 1


def test_branch_with_non_bot_commit_skips_conflict_without_push(tmp_path: Path) -> None:
    work, remote, base_sha = _init_repo_with_remote(tmp_path)
    bridge = FakeGitHubBridge(remote_repo=remote, default_sha=base_sha)

    plan_key = compute_plan_key("acme/demo", "PKG-npm:lodash", RemediationAction.BUMP)
    branch = derive_branch_name(plan_key, "PKG-npm:lodash")
    _run_git(work, "checkout", "-b", branch)
    _run_git(work, "config", "user.name", "Human Dev")
    _run_git(work, "config", "user.email", "dev@example.com")
    (work / "NOTES.md").write_text("manual work\n", encoding="utf-8")
    _run_git(work, "add", "NOTES.md")
    _run_git(work, "commit", "-m", "human commit")
    _run_git(work, "push", "-u", "origin", branch)
    _run_git(work, "checkout", "main")

    pushed_cmds: List[List[str]] = []
    orig_run = subprocess.run

    def spy_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(cmd, list) and "push" in cmd:
            pushed_cmds.append(list(cmd))
        return orig_run(cmd, *args, **kwargs)

    with patch("vulnflow.mcp_servers.git_server.subprocess.run", side_effect=spy_run):
        res, _ = _run_lodash_workflow(work, bridge, run_id="RUN-conflict")

    assert res.reconcile_outcome == ReconcileOutcome.SKIPPED_CONFLICT.value
    assert res.exit_code == 0
    assert res.patches == []
    assert pushed_cmds == []
    assert bridge.create_calls == []


def test_http_422_from_pr_create_looks_up_and_returns_existing_pr(tmp_path: Path) -> None:
    work, remote, _ = _init_repo_with_remote(tmp_path)
    _run_git(work, "checkout", "-b", "vulnflow/fix-422")
    (work / "README.md").write_text("fix\n", encoding="utf-8")
    _run_git(work, "add", "README.md")
    _run_git(work, "commit", "-m", "bot commit")
    rev = _run_git(work, "rev-parse", "HEAD")

    bridge = GitHubMCPBridge()
    bridge.token = "test-token"
    existing_pr = {
        "number": 77,
        "html_url": "https://github.com/acme/demo/pull/77",
        "state": "open",
        "title": "Existing PR",
        "body": "",
        "head": {"ref": "vulnflow/fix-422", "sha": rev},
        "base": {"ref": "main", "sha": "base"},
    }

    list_calls = {"count": 0}

    class FakeResp:
        def __init__(self, payload: Any, code: int = 200) -> None:
            self._raw = json.dumps(payload).encode("utf-8")
            self._code = code

        def __enter__(self) -> FakeResp:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def getcode(self) -> int:
            return self._code

        def read(self) -> bytes:
            return self._raw

    def fake_urlopen(req: Any, timeout: float = 10.0) -> FakeResp:
        del timeout
        if req.get_method() == "GET" and "/pulls?" in req.full_url:
            list_calls["count"] += 1
            # First lookup (pre-create) empty to simulate race; post-422 lookup returns existing PR.
            if list_calls["count"] == 1:
                return FakeResp([])
            return FakeResp([existing_pr])
        if req.get_method() == "POST" and req.full_url.endswith("/pulls"):
            raise urllib.error.HTTPError(
                req.full_url,
                422,
                "Unprocessable Entity",
                hdrs=None,  # type: ignore[arg-type]
                fp=io.BytesIO(b'{"message":"A pull request already exists"}'),
            )
        raise AssertionError(f"Unexpected request: {req.get_method()} {req.full_url}")

    git_srv = GitServer()
    with (
        patch("vulnflow.mcp_servers.external.urllib.request.urlopen", side_effect=fake_urlopen),
        patch.object(external_mcp, "github_mcp_bridge", bridge),
        patch("vulnflow.mcp_servers.git_server.github_mcp_bridge", bridge),
        patch.object(GitServer, "_extract_repo_name", return_value="acme/demo"),
    ):
        res = git_srv.pr_create(
            "vulnflow/fix-422",
            "body",
            title="fix",
            repo_dir=str(work),
            expected_revision=rev,
        )

    assert res["status"] == "opened"
    assert res["pr_number"] == 77
    assert res["pr_url"] == "https://github.com/acme/demo/pull/77"
    assert res.get("existing") is True


def test_repo_wide_no_plain_git_push_force() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    offenders: List[str] = []
    force_re = re.compile(r"--force(?!-with-lease)")
    for folder in ("src", "api", "scripts", "ci-templates"):
        root = repo_root / folder
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix not in {".py", ".sh", ".yml", ".yaml"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for idx, line in enumerate(text.splitlines(), 1):
                if force_re.search(line):
                    # Allow non-git container/worktree cleanup flags, forbid any git push --force or git_server --force
                    if "push" in line or path.name in {"git_server.py", "reconcile.py", "external.py"}:
                        offenders.append(f"{path.relative_to(repo_root)}:{idx}: {line.strip()}")
    assert offenders == [], f"Found disallowed --force without -with-lease: {offenders}"


def test_identity_determinism() -> None:
    p1 = RemediationPlan(
        id="PLAN-1",
        finding_ids=["FND-B", "FND-A"],
        root_cause_id="PKG-npm:lodash",
        target_package="npm:lodash",
        target_version="4.17.21",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.AUTO,
        policy_result=PolicyResult(status="approved"),
        evidence=[{"cve": "CVE-2020-8203"}],
    )
    p2 = RemediationPlan(
        id="PLAN-2",
        finding_ids=["FND-A", "FND-B"],
        root_cause_id="PKG-npm:lodash",
        target_package="npm:lodash",
        target_version="4.17.21",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.AUTO,
        policy_result=PolicyResult(status="approved"),
        evidence=[{"cve": "CVE-2020-8203"}],
    )
    assign_plan_identity(p1, repo_id="acme/demo")
    assign_plan_identity(p2, repo_id="acme/demo")
    assert p1.plan_key == p2.plan_key
    assert p1.fingerprint == p2.fingerprint
    assert p1.branch_name == p2.branch_name
    assert p1.branch_name is not None and p1.branch_name.startswith("vulnflow/fix-")
    assert compute_plan_fingerprint(p1) == compute_plan_fingerprint(p2)
