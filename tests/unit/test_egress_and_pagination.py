"""
tests/unit/test_egress_and_pagination.py
Regression tests for Supabase egress reduction, run summaries, server-side pagination,
on-demand detail sections, tenant isolation, approval summaries, and SSE event bus.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from api import main as api_main
from api.routes import approvals as approvals_route
from api.routes.approvals import get_approval_detail, get_approval_summary
from api.routes.events import format_sse_event, get_events_config
from api.routes.runs import get_run_report, get_run_section, list_runs_paginated
from vulnflow.api.events import EventBus
from vulnflow.contracts.finding import Finding, FindingType, LocationInfo, SeverityLevel
from vulnflow.contracts.remediation_plan import PolicyResult, RemediationAction, RemediationPlan, RiskTier
from vulnflow.contracts.state import VulnFlowState
from vulnflow.store.run_store import RunStore
from vulnflow.store.supabase_store import SupabaseConfig, SupabaseStore


def _make_state(
    run_id: str,
    *,
    repo_path: str = "acme/payments",
    terminal_status: str = "completed",
    exit_code: int = 0,
    num_findings: int = 5,
) -> VulnFlowState:
    findings = [
        Finding(
            id=f"FND-{run_id}-{i}",
            type=FindingType.VULN,
            scanner="trivy",
            repo=repo_path,
            package=f"npm:pkg-{i}",
            version="1.0.0",
            cve=[f"CVE-2026-000{i}"],
            severity=SeverityLevel.HIGH if i % 2 == 0 else SeverityLevel.MEDIUM,
            location=LocationInfo(file_path="package.json", dependency_path=["app", f"npm:pkg-{i}"]),
            fix_versions=["1.0.1"],
        )
        for i in range(num_findings)
    ]
    plan = RemediationPlan(
        id=f"PLAN-{run_id}-1",
        finding_ids=[findings[0].id],
        root_cause_id="PKG-npm:pkg-0",
        target_package="npm:pkg-0",
        target_version="1.0.1",
        action=RemediationAction.BUMP,
        risk_tier=RiskTier.REVIEW if terminal_status == "pending_approval" else RiskTier.AUTO,
        requires_approval=(terminal_status == "pending_approval"),
        rationale="Upgrade pkg-0 to patched release 1.0.1.",
        policy_result=PolicyResult(status="unknown" if terminal_status == "pending_approval" else "approved", reason="Review required"),
        evidence=[{"diff": "--- a/package.json\n+++ b/package.json\n-1.0.0\n+1.0.1"}],
    )
    st = VulnFlowState(
        run_id=run_id,
        repo_path=repo_path,
        mode="pr",
        ecosystem="npm",
        findings=findings,
        deduped_findings=findings[:2],
        root_cause_groups=[
            {
                "root_cause_id": "PKG-npm:pkg-0",
                "root_cause_package": "npm:pkg-0",
                "dependency_chain": ["app", "npm:pkg-0"],
                "findings": [findings[0].to_dict()],
            }
        ],
        plans=[plan],
        pending_approval_plans=[plan] if terminal_status == "pending_approval" else [],
        approved_plans=[] if terminal_status == "pending_approval" else [plan],
        patches=[{"plan_id": plan.id, "branch": f"vulnflow/{run_id}", "file_path": "package.json", "diff": "+1.0.1"}],
        pull_requests=[{"title": f"Fix {run_id}", "branch": f"vulnflow/{run_id}", "pr_url": "https://github.com/acme/payments/pull/42", "status": "open"}],
        verification_results=[{"branch": f"vulnflow/{run_id}", "verified": True, "rescan_clean": True, "details": "Verified clean"}],
        audit_events=[
            {"timestamp": 100.0, "node": "ingest", "event_type": "INGESTION_COMPLETED", "actor": "system", "payload": {"count": num_findings}},
            {"timestamp": 102.0, "node": "graph", "event_type": "GRAPH_RAG_CONTEXT_BUILT", "actor": "system", "payload": {"plan_id": plan.id, "affected_services": 2, "affected_repositories": 1}},
        ],
        exit_code=exit_code,
        terminal_status=terminal_status,
    )
    return st


def test_run_list_returns_lightweight_summaries_and_server_pagination(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = RunStore(base_dir=str(tmp_path / "runs"))
    for i in range(25):
        status = "pending_approval" if i % 5 == 0 else ("blocked" if i % 7 == 0 else "completed")
        exit_code = 10 if status == "pending_approval" else (20 if status == "blocked" else 0)
        repo = "acme/payments" if i % 2 == 0 else "acme/billing"
        st = _make_state(f"RUN-{i:03d}", repo_path=repo, terminal_status=status, exit_code=exit_code)
        st.created_at = 1_000_000 + i  # type: ignore[attr-defined]
        store.save_run(st)

    monkeypatch.setattr("api.routes.runs.default_run_store", store)

    default_page = list_runs_paginated()
    assert len(default_page["runs"]) == 10
    assert default_page["pagination"]["limit"] == 10
    assert default_page["pagination"]["total"] == 25
    assert default_page["pagination"]["total_pages"] == 3

    page1 = list_runs_paginated(page=1, limit=20)
    assert len(page1["runs"]) == 20
    assert page1["pagination"]["page"] == 1
    assert page1["pagination"]["limit"] == 20
    assert page1["pagination"]["total"] == 25
    assert page1["pagination"]["total_pages"] == 2
    assert page1["pagination"]["has_next"] is True
    assert page1["pagination"]["has_prev"] is False

    # Verify zero heavy evidence blobs leak into summary payload
    for item in page1["runs"]:
        assert "evidence_snapshot" not in item
        assert "audit_events" not in item
        assert "findings" not in item
        assert "patches" not in item
        assert item["findings_count"] == 5
        assert item["root_cause_count"] == 1
        assert "severity_summary" in item
        assert item["branch"] is not None

    page2 = list_runs_paginated(page=2, limit=20)
    assert len(page2["runs"]) == 5
    assert page2["pagination"]["has_next"] is False
    assert page2["pagination"]["has_prev"] is True

    # Status and repository filtering
    pending_page = list_runs_paginated(status="pending_approval")
    assert all(r["terminal_status"] == "pending_approval" for r in pending_page["runs"])
    assert pending_page["pagination"]["total"] == 5

    billing_page = list_runs_paginated(repo="billing")
    assert all("billing" in r["repo_path"] for r in billing_page["runs"])
    assert billing_page["pagination"]["total"] == 12


def test_on_demand_run_sections_pagination_and_report_preservation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = RunStore(base_dir=str(tmp_path / "runs"))
    st = _make_state("RUN-detail-01", num_findings=8)
    store.save_run(st)
    monkeypatch.setattr("api.routes.runs.default_run_store", store)

    overview = get_run_section("RUN-detail-01", "overview")
    assert overview is not None
    assert overview["run_id"] == "RUN-detail-01"
    assert overview["findings_count"] == 8
    assert "findings" not in overview
    assert "audit_events" not in overview

    findings_p1 = get_run_section("RUN-detail-01", "findings", offset=0, limit=3)
    assert findings_p1 is not None
    assert findings_p1["total"] == 8
    assert len(findings_p1["items"]) == 3

    high_only = get_run_section("RUN-detail-01", "findings", offset=0, limit=20, severity="high")
    assert high_only is not None
    assert high_only["total"] == 4
    assert all(f["severity"] == "high" for f in high_only["items"])

    plans_sec = get_run_section("RUN-detail-01", "plans", offset=0, limit=10)
    assert plans_sec is not None and plans_sec["total"] == 1

    logs_sec = get_run_section("RUN-detail-01", "logs", offset=0, limit=10)
    assert logs_sec is not None and len(logs_sec["patches"]) == 1

    ver_sec = get_run_section("RUN-detail-01", "verification", offset=0, limit=10)
    assert ver_sec is not None and ver_sec["items"][0]["verified"] is True

    audit_sec = get_run_section("RUN-detail-01", "audit", offset=0, limit=1)
    assert audit_sec is not None
    assert audit_sec["total"] == 2
    assert len(audit_sec["items"]) == 1

    deps_sec = get_run_section("RUN-detail-01", "dependencies")
    assert deps_sec is not None
    assert len(deps_sec["root_cause_groups"]) == 1
    assert len(deps_sec["audit_events"]) == 1

    # Invalid run IDs and sections fail closed
    assert get_run_section("../etc/passwd", "overview") is None
    assert get_run_section("RUN-detail-01", "unknown_section") is None

    # Full report reconstruction still works without regression
    md = get_run_report("RUN-detail-01")
    assert md is not None
    assert "RUN-detail-01" in md or "RUN\\-detail\\-01" in md


def test_supabase_summary_query_excludes_state_and_enforces_tenant_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = SupabaseStore(
        SupabaseConfig(
            url="https://example.supabase.co",
            key="sb_secret_test",
            organization_slug="tenant-alpha",
        )
    )
    captured_requests: list[tuple[str, str, dict[str, str], dict[str, str]]] = []

    def fake_request_raw(
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        query: dict[str, str] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[Any, dict[str, str]]:
        captured_requests.append((method, path, dict(query or {}), dict(extra_headers or {})))
        return (
            [
                {
                    "external_run_id": "RUN-alpha-1",
                    "status": "completed",
                    "branch": "vulnflow/fix-1",
                    "execution_mode": "pr",
                    "ecosystem": "npm",
                    "exit_code": 0,
                    "findings_count": 3,
                    "deduped_findings_count": 1,
                    "root_cause_count": 1,
                    "plans_count": 1,
                    "approved_count": 1,
                    "pending_approval_count": 0,
                    "fixes_applied": 1,
                    "prs_count": 1,
                    "prs_summary": [{"title": "Bump lodash", "branch": "vulnflow/fix-1"}],
                    "severity_summary": {"high": 3},
                    "has_report": True,
                    "created_at": "2026-12-06T10:00:00Z",
                    "updated_at": "2026-12-06T10:05:00Z",
                    "vulnflow_repositories": {
                        "repository_key": "tenant-alpha/service-a",
                        "vulnflow_organizations": {"slug": "tenant-alpha"},
                    },
                }
            ],
            {"content-range": "0-0/1"},
        )

    monkeypatch.setattr(store, "_request_raw", fake_request_raw)

    result = store.list_runs_paginated(
        limit=20,
        offset=0,
        status="completed",
        query_text="RUN-alpha,evil()",
    )
    assert result["total"] == 1
    assert len(result["runs"]) == 1
    assert "evidence_snapshot" not in result["runs"][0]

    _, path, query, headers = captured_requests[0]
    assert path == "vulnflow_run_summaries"
    assert query["organization_slug"] == "eq.tenant-alpha"
    assert "state" not in query["select"]
    assert "plan_snapshot" not in query["select"]
    assert headers.get("Prefer") == "count=exact"
    # Filter delimiter injection characters are stripped
    assert "evil()" not in query["or"]
    assert "RUN-alphaevil" in query["or"]

    # Default list_runs without query uses vulnflow_runs explicit summary columns
    captured_requests.clear()
    page2 = store.list_runs_paginated(limit=20, offset=20, repo_path="tenant-alpha/service-a")
    assert page2["total"] == 1
    _, path2, query2, _ = captured_requests[0]
    assert path2 == "vulnflow_runs"
    assert query2["vulnflow_repositories.vulnflow_organizations.slug"] == "eq.tenant-alpha"
    assert query2["vulnflow_repositories.repository_key"] == "eq.tenant-alpha/service-a"
    assert "state" not in query2["select"]
    assert "vulnflow_workflow_checkpoints" not in query2["select"]


def test_approval_summary_is_under_1kb_and_skips_full_run_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = SupabaseStore(
        SupabaseConfig(
            url="https://example.supabase.co",
            key="sb_secret_test",
            organization_slug="acme",
        )
    )
    monkeypatch.setattr(SupabaseStore, "from_env", classmethod(lambda cls: store))
    monkeypatch.setattr(
        store,
        "list_pending_summaries",
        lambda _repo=None: [
            {
                "organization_slug": "acme",
                "repository_key": "acme/payments",
                "approval_request_id": "APR-1",
                "plan_id": "PLAN-1",
                "target_package": "npm:lodash",
                "current_version": "4.17.15",
                "target_version": "4.17.21",
                "action": "bump",
                "risk_tier": "review",
                "ecosystem": "npm",
                "required_groups": ["security"],
                "satisfied_groups": [],
                "run_id": "RUN-1",
                "created_at": "2026-12-06T12:00:00Z",
            }
        ],
    )
    monkeypatch.setattr(store, "count_pending_runs", lambda _repo=None: 1)

    def _forbidden_list_runs(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
        raise AssertionError("get_approval_summary must not scan full runs")

    monkeypatch.setattr(approvals_route.default_run_store, "list_runs", _forbidden_list_runs)

    summary = get_approval_summary()
    raw_bytes = len(
        json.dumps(summary.model_dump(mode="json", by_alias=True, exclude_none=True)).encode("utf-8")
    )
    assert summary.count == 1
    assert summary.recorded_pending_runs == 1
    assert raw_bytes < 1024
    assert "diff" not in summary.model_dump()["plans"][0]

    # On-demand detail fetches diff and rationale only for requested plan
    monkeypatch.setattr(
        store,
        "get_approval_detail",
        lambda plan_id, repo_path=None: {
            "id": plan_id,
            "approvalRequestId": "APR-1",
            "repo": repo_path or "acme/payments",
            "targetPackage": "npm:lodash",
            "currentVersion": "4.17.15",
            "proposedVersion": "4.17.21",
            "action": "BUMP",
            "riskTier": "REVIEW",
            "ecosystem": "npm",
            "reason": "Requires security sign-off.",
            "rationale": "Fixes prototype pollution.",
            "diff": "--- a/package.json\n+++ b/package.json",
            "status": "pending",
            "requiredGroups": ["security"],
            "satisfiedGroups": [],
            "decisions": [],
            "createdAt": "2026-12-06T12:00:00Z",
        },
    )
    detail = get_approval_detail("PLAN-1", repo_path="acme/payments")
    assert detail is not None
    assert detail.diff.startswith("--- a/package.json")
    assert detail.rationale == "Fixes prototype pollution."


def test_event_bus_and_asgi_new_routes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    bus = EventBus(replay_size=10)
    ev1 = bus.publish("approval_changed", entity_type="approval", entity_id="PLAN-1", status="pending", repo="acme/payments")
    ev2 = bus.publish("run_changed", entity_type="run", entity_id="RUN-1", status="completed", repo="acme/payments")

    # Compact invalidation payload (< 300 bytes) without complete run objects
    assert len(format_sse_event(ev2)) < 300
    sub, missed = bus.subscribe(last_event_id=ev1["id"])
    assert [m["id"] for m in missed] == [ev2["id"]]
    bus.unsubscribe(sub)

    cfg = get_events_config()
    assert cfg["sse_enabled"] is True

    # Test ASGI routes if PurePythonASGIApp or FastAPI is mounted
    if not hasattr(api_main.app, "routes"):
        store = RunStore(base_dir=str(tmp_path / "runs"))
        store.save_run(_make_state("RUN-asgi-1"))
        monkeypatch.setattr("api.routes.runs.default_run_store", store)

        async def _call(path: str, qs: str = "") -> tuple[int, dict[str, Any]]:
            sent: list[dict[str, Any]] = []

            async def _receive() -> dict[str, Any]:
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(msg: dict[str, Any]) -> None:
                sent.append(msg)

            await api_main.app(
                {
                    "type": "http",
                    "method": "GET",
                    "path": path,
                    "query_string": qs.encode("utf-8"),
                    "headers": [],
                },
                _receive,
                _send,
            )
            status = sent[0]["status"]
            body = json.loads(sent[1]["body"].decode("utf-8"))
            return status, body

        s1, b1 = asyncio.run(_call("/api/runs", "limit=20&page=1"))
        assert s1 == 200
        assert b1["pagination"]["limit"] == 20
        assert "evidence_snapshot" not in b1["runs"][0]

        s2, b2 = asyncio.run(_call("/api/runs/RUN-asgi-1/findings", "limit=2&offset=0"))
        assert s2 == 200
        assert len(b2["items"]) == 2
        assert b2["total"] == 5

        s3, b3 = asyncio.run(_call("/api/approvals/summary"))
        assert s3 == 200
        assert "count" in b3
