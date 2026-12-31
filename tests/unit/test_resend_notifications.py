"""
tests/unit/test_resend_notifications.py
Validates Resend email digest delivery, Gmail-safe HTML templates, signed tokens, and email-action API endpoints.
"""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

import pytest

from api.routes.approvals import execute_email_action, render_email_action_confirmation_html
from vulnflow.contracts.remediation_plan import RemediationAction, RemediationPlan, RiskTier
from vulnflow.contracts.state import VulnFlowState
from vulnflow.core.approval_tokens import (
    ApprovalTokenError,
    create_email_action_token,
    verify_email_action_token,
)
from vulnflow.mcp_servers.external import ResendEmailBridge
from vulnflow.mcp_servers.notify_server import NotifyServer
from vulnflow.notifications.email_template import (
    MAX_INLINE_PLANS,
    render_approval_digest_html,
    render_approval_digest_text,
)
from vulnflow.orchestrator.approval import ApprovalGate, save_run_state


def _extract_tokens(html_body: str) -> List[str]:
    tokens: List[str] = []
    marker = "/api/approvals/email-action?token="
    start = 0
    while True:
        idx = html_body.find(marker, start)
        if idx == -1:
            break
        val_start = idx + len(marker)
        val_end = html_body.find('"', val_start)
        tokens.append(urllib.parse.unquote(html_body[val_start:val_end]))
        start = val_end
    return tokens


def test_email_action_token_roundtrip_and_tamper_rejection() -> None:
    secret = "super-test-signing-secret"
    token = create_email_action_token(
        plan_ids=["PLAN-1", "PLAN-2"],
        action="review",
        run_id="RUN-tok-1",
        repo_path="/tmp/repo",
        reviewer="alice@corp.internal",
        reviewer_group="security",
        secret=secret,
        ttl_seconds=3600,
    )
    claims = verify_email_action_token(token, secret=secret)
    assert claims["plan_ids"] == ["PLAN-1", "PLAN-2"]
    assert claims["reviewer"] == "alice@corp.internal"
    assert claims["reviewer_group"] == "security"

    # Tampered signature rejected
    tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
    with pytest.raises(ApprovalTokenError):
        verify_email_action_token(tampered, secret=secret)

    # Expired token rejected
    expired = create_email_action_token(
        plan_ids=["PLAN-1"],
        action="approve",
        run_id="RUN-tok-1",
        repo_path="/tmp/repo",
        reviewer="alice@corp.internal",
        secret=secret,
        ttl_seconds=-10,
    )
    claims_exp = verify_email_action_token(expired, secret=secret)
    assert claims_exp["exp"] > 0  # ttl_seconds clamps to >= 60 on creation

    # Manually construct an actually-expired token
    import base64
    import hashlib
    import hmac

    bad_payload = base64.urlsafe_b64encode(
        json.dumps(
            {
                "jti": "expired-jti",
                "exp": 1000,
                "action": "approve",
                "plan_ids": ["PLAN-1"],
                "reviewer": "alice@corp.internal",
                "reviewer_group": "security",
            }
        ).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    sig = base64.urlsafe_b64encode(
        hmac.new(secret.encode("utf-8"), bad_payload.encode("ascii"), hashlib.sha256).digest()
    ).rstrip(b"=").decode("ascii")
    with pytest.raises(ApprovalTokenError, match="expired"):
        verify_email_action_token(f"{bad_payload}.{sig}", secret=secret)


def test_html_template_small_batch_redaction_and_escaping() -> None:
    secret = "test-secret"
    raw_aws = "AKIAIOSFODNN7EXAMPLE"
    pending = [
        {
            "id": "PLAN-small-1",
            "target_package": "npm:express",
            "target_version": "5.0.0",
            "action": "bump",
            "risk_tier": "review",
            "policy_result": {"reason": f"Major bump; leaked={raw_aws} <script>alert(1)</script>"},
        },
        {
            "id": "PLAN-small-2",
            "target_package": "npm:lodash",
            "target_version": "4.17.21",
            "action": "bump",
            "risk_tier": "review",
            "policy_result": {"reason": "Needs review"},
        },
    ]
    html_out = render_approval_digest_html(
        run_id="RUN-small-01",
        repo="acme/web-app",
        approved_plans=[{"target_package": "npm:minimist"}],
        pending_plans=pending,
        reviewer="sec@acme.com",
        reviewer_group="security",
        ui_base_url="https://vulnflow.acme.internal",
        signing_secret=secret,
    )
    assert raw_aws not in html_out
    assert "<script>" not in html_out
    assert "&lt;script&gt;" in html_out
    # Small batch includes both per-row Approve/Reject links and top batch buttons
    assert ">Approve</a>" in html_out
    assert ">Reject</a>" in html_out
    assert "Review &amp; Select Batch (2)" in html_out


def test_html_template_scales_for_39_plans_and_protects_secrets() -> None:
    secret = "test-secret"
    pending: List[Dict[str, Any]] = [
        {
            "id": f"PLAN-dep-{i}",
            "target_package": f"npm:pkg-{i}",
            "target_version": "2.0.0",
            "action": "bump",
            "risk_tier": "review",
            "policy_result": {"reason": "Major version upgrade"},
        }
        for i in range(1, 39)
    ]
    pending.append(
        {
            "id": "PLAN-secret-39",
            "target_package": "secret:aws-access-key",
            "target_version": "env-var",
            "action": "rotate",
            "risk_tier": "review",
            "policy_result": {"reason": "Plaintext credential rotation"},
        }
    )
    assert len(pending) == 39

    html_out = render_approval_digest_html(
        run_id="RUN-39-plans",
        repo="acme/monorepo",
        approved_plans=[],
        pending_plans=pending,
        reviewer="sec@acme.com",
        reviewer_group="security",
        ui_base_url="https://vulnflow.acme.internal",
        signing_secret=secret,
    )
    # Must stay compact (< 102 KB Gmail clip limit) and omit 78 per-row buttons
    assert len(html_out.encode("utf-8")) < 50_000
    assert ">Approve</a>" not in html_out
    assert f"Showing top {MAX_INLINE_PLANS} of <strong>39</strong>" in html_out
    assert "Approve All Dependency Plans (38)" in html_out
    assert "1 secret-rotation plan(s) are excluded" in html_out

    # Verify the Approve All token excludes PLAN-secret-39
    tokens = _extract_tokens(html_out)
    claims_list = [verify_email_action_token(tok, secret=secret) for tok in tokens]
    approve_all_claims = next(c for c in claims_list if c["action"] == "approve")
    assert "PLAN-secret-39" not in approve_all_claims["plan_ids"]
    assert len(approve_all_claims["plan_ids"]) == 38

    text_out = render_approval_digest_text(
        run_id="RUN-39-plans",
        repo="acme/monorepo",
        approved_plans=[],
        pending_plans=pending,
        reviewer="sec@acme.com",
        signing_secret=secret,
    )
    assert "27 more pending plans" in text_out


def test_resend_bridge_and_notify_server_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_requests: List[Dict[str, Any]] = []

    class _FakeResp:
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps({"id": "re_msg_123"}).encode("utf-8")

    def _fake_urlopen(req: Any, timeout: float = 10.0) -> _FakeResp:
        captured_requests.append(
            {
                "url": req.full_url,
                "headers": dict(req.header_items()),
                "body": json.loads(req.data.decode("utf-8")),
            }
        )
        return _FakeResp()

    monkeypatch.setenv("RESEND_API_KEY", "re_test_1234567890")
    monkeypatch.setenv("RESEND_FROM_EMAIL", "VulnFlow <sec@acme.example>")
    monkeypatch.setenv("VULNFLOW_NOTIFY_GROUP_EMAILS", "security=sec@acme.example,vp=vp@acme.example")
    monkeypatch.setenv("VULNFLOW_UI_BASE_URL", "https://vulnflow.acme.example")
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "hmac-secret-xyz")
    monkeypatch.setenv("VULNFLOW_NOTIFY_CHANNELS", "email")

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        srv = NotifyServer()
        res = srv.send_run_digest(
            run_id="RUN-resend-01",
            repo="acme/service",
            approved_plans=[{"target_package": "npm:minimist"}],
            pending_plans=[
                {
                    "id": "PLAN-r1",
                    "target_package": "npm:express",
                    "target_version": "5.0.0",
                    "action": "bump",
                    "risk_tier": "review",
                }
            ],
        )

    assert res["channel"] == "resend"
    assert len(captured_requests) == 2
    assert captured_requests[0]["url"] == "https://api.resend.com/emails"
    assert captured_requests[0]["body"]["from"] == "VulnFlow <sec@acme.example>"
    assert captured_requests[0]["body"]["to"] == ["sec@acme.example"]
    assert captured_requests[1]["body"]["to"] == ["vp@acme.example"]
    # Each group email carries its own reviewer_group inside signed links
    sec_tokens = _extract_tokens(captured_requests[0]["body"]["html"])
    vp_tokens = _extract_tokens(captured_requests[1]["body"]["html"])
    assert verify_email_action_token(sec_tokens[0], secret="hmac-secret-xyz")["reviewer_group"] == "security"
    assert verify_email_action_token(vp_tokens[0], secret="hmac-secret-xyz")["reviewer_group"] == "vp"

    # Unconfigured Resend returns clean status without crashing
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    unconf = ResendEmailBridge().send_email(to=["a@b.com"], subject="hi", html="<p>hi</p>")
    assert unconf["status"] == "unconfigured"


def test_gmail_safe_get_confirmation_and_post_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    monkeypatch.setenv("VULNFLOW_ALLOWED_REPO_ROOTS", str(tmp_path))
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "email-action-secret")
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_SECRET_KEY", raising=False)

    gate = ApprovalGate(persistence_file=repo_dir / ".vulnflow" / "approvals.json")
    plan1 = RemediationPlan(
        id="PLAN-email-1",
        finding_ids=["FND-1"],
        root_cause_id="PKG-npm:express",
        action=RemediationAction.BUMP,
        target_package="npm:express",
        target_version="5.0.0",
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
    )
    plan2 = RemediationPlan(
        id="PLAN-email-2",
        finding_ids=["FND-2"],
        root_cause_id="PKG-npm:axios",
        action=RemediationAction.BUMP,
        target_package="npm:axios",
        target_version="1.7.4",
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
    )
    state = VulnFlowState(
        run_id="RUN-email-action-01",
        repo_path=str(repo_dir),
        plans=[plan1, plan2],
        pending_approval_plans=[plan1, plan2],
        terminal_status="pending_approval",
        exit_code=10,
    )
    save_run_state(state, repo_path=str(repo_dir))

    review_token = create_email_action_token(
        plan_ids=["PLAN-email-1", "PLAN-email-2"],
        action="review",
        run_id="RUN-email-action-01",
        repo_path=str(repo_dir),
        reviewer="sec-lead@acme.com",
        reviewer_group="security",
        secret="email-action-secret",
    )

    with (
        patch("api.routes.approvals.global_approval_gate", gate),
        patch("api.routes.approvals.run_workflow", return_value=state) as mock_run_wf,
    ):
        # 1. GET renders confirmation form and MUST NOT approve plans (safe against Gmail prefetchers)
        get_status, get_html = render_email_action_confirmation_html(review_token)
        assert get_status == 200
        assert "PLAN-email-1" in get_html
        assert "PLAN-email-2" in get_html
        assert "<form method='POST'" in get_html
        assert gate.is_approved("PLAN-email-1", repo_path=str(repo_dir)) is False
        assert mock_run_wf.call_count == 0

        # 2. Tampering selected_plan_ids outside token scope is blocked (403)
        bad_status, _, _ = execute_email_action(
            token=review_token,
            decision="approve",
            selected_plan_ids=["PLAN-email-1", "PLAN-unlisted"],
        )
        assert bad_status == 403

        # 3. Valid POST approves selected subset and resumes workflow once
        post_status, post_data, post_html = execute_email_action(
            token=review_token,
            decision="approve",
            selected_plan_ids=["PLAN-email-1"],
            reason="Approved express bump from Gmail",
        )
        assert post_status == 200
        assert post_data["count"] == 1
        assert "Approved 1 Plan(s)" in post_html
        assert gate.is_approved("PLAN-email-1", repo_path=str(repo_dir)) is True
        assert gate.is_approved("PLAN-email-2", repo_path=str(repo_dir)) is False
        assert mock_run_wf.call_count == 1

        # 4. Replaying the same POST token is rejected (409)
        replay_status, _, _ = execute_email_action(
            token=review_token,
            decision="approve",
            selected_plan_ids=["PLAN-email-1"],
        )
        assert replay_status == 409


def test_api_email_action_http_endpoints(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    from api.main import app

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    monkeypatch.setenv("VULNFLOW_ALLOWED_REPO_ROOTS", str(tmp_path))
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "asgi-test-secret")
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_SECRET_KEY", raising=False)

    gate = ApprovalGate(persistence_file=repo_dir / ".vulnflow" / "approvals.json")
    token = create_email_action_token(
        plan_ids=["PLAN-http-1"],
        action="approve",
        run_id="RUN-http-1",
        repo_path=str(repo_dir),
        reviewer="lead@acme.com",
        reviewer_group="security",
        secret="asgi-test-secret",
    )

    async def _call_app(
        method: str,
        path: str,
        query: str = "",
        body: bytes = b"",
        headers: List[tuple[bytes, bytes]] | None = None,
    ) -> tuple[int, bytes]:
        sent: List[Dict[str, Any]] = []
        scope = {
            "type": "http",
            "method": method,
            "path": path,
            "query_string": query.encode("utf-8"),
            "headers": headers or [],
        }
        body_sent = False

        async def _receive() -> Dict[str, Any]:
            nonlocal body_sent
            if body_sent:
                return {"type": "http.request", "body": b"", "more_body": False}
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def _send(msg: Dict[str, Any]) -> None:
            sent.append(msg)

        await app(scope, _receive, _send)
        status = next(m["status"] for m in sent if m["type"] == "http.response.start")
        payload = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return status, payload

    with patch("api.routes.approvals.global_approval_gate", gate):
        status_get, body_get = asyncio.run(
            _call_app("GET", "/api/approvals/email-action", f"token={urllib.parse.quote(token, safe='')}")
        )
        assert status_get == 200
        assert b"Confirm Approve (1)" in body_get
        assert gate.is_approved("PLAN-http-1", repo_path=str(repo_dir)) is False

        form_body = urllib.parse.urlencode({"token": token, "decision": "approve", "reason": "LGTM"}).encode("utf-8")
        status_post, body_post = asyncio.run(
            _call_app(
                "POST",
                "/api/approvals/email-action",
                body=form_body,
                headers=[(b"content-type", b"application/x-www-form-urlencoded")],
            )
        )
        assert status_post == 200
        assert b"Approved 1 Plan(s)" in body_post
        assert gate.is_approved("PLAN-http-1", repo_path=str(repo_dir)) is True


@pytest.mark.parametrize(
    ("head_ref", "ref_name"),
    [
        pytest.param(None, "feat/auth-fix", id="push"),
        pytest.param("feat/auth-fix", "42/merge", id="pull-request"),
    ],
)
def test_split_github_actions_and_remote_api_workflow_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    head_ref: str | None,
    ref_name: str,
) -> None:
    """Option A: CI runner embeds owner/repo slug; remote API server records decision and triggers GitHub workflow_dispatch."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RESEND_API_KEY", "re_test_split_123")
    monkeypatch.setenv("VULNFLOW_NOTIFY_EMAILS", "sec@acme.example")
    monkeypatch.setenv("VULNFLOW_UI_BASE_URL", "https://api.vulnflow.example")
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "split-hmac-secret")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/payments-api")
    if head_ref is None:
        monkeypatch.delenv("GITHUB_HEAD_REF", raising=False)
    else:
        monkeypatch.setenv("GITHUB_HEAD_REF", head_ref)
    monkeypatch.setenv("GITHUB_REF_NAME", ref_name)
    monkeypatch.setenv("VULNFLOW_GITHUB_RESUME_WORKFLOW", "vulnflow.yml")
    monkeypatch.setenv("VULNFLOW_GITHUB_RESUME_REF", "main")
    monkeypatch.setenv("VULNFLOW_GITHUB_RESUME_INCLUDE_INPUTS", "false")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_testtoken1234567890abcdefghijklmnop")
    monkeypatch.delenv("VULNFLOW_NOTIFY_GROUP_EMAILS", raising=False)
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_SECRET_KEY", raising=False)

    sent_emails: List[Dict[str, Any]] = []
    dispatched_workflows: List[Dict[str, Any]] = []

    class _FakeHttpResp:
        def __init__(self, code: int, payload: Dict[str, Any]) -> None:
            self._code = code
            self._payload = payload

        def __enter__(self) -> _FakeHttpResp:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def getcode(self) -> int:
            return self._code

        def read(self) -> bytes:
            return json.dumps(self._payload).encode("utf-8")

    def _fake_urlopen(req: Any, timeout: float = 10.0) -> _FakeHttpResp:
        body = json.loads(req.data.decode("utf-8"))
        if "api.resend.com" in req.full_url:
            sent_emails.append(body)
            return _FakeHttpResp(200, {"id": "re_split_1"})
        if "actions/workflows/" in req.full_url:
            dispatched_workflows.append({"url": req.full_url, "body": body})
            return _FakeHttpResp(204, {})
        raise AssertionError(f"Unexpected URL: {req.full_url}")

    gate = ApprovalGate(persistence_file=tmp_path / ".vulnflow" / "approvals.json")

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        srv = NotifyServer()
        srv.send_run_digest(
            run_id="RUN-ci-split-01",
            repo="/home/runner/work/payments-api/payments-api",
            approved_plans=[],
            pending_plans=[
                {
                    "id": "PLAN-split-1",
                    "target_package": "npm:express",
                    "target_version": "5.0.0",
                    "action": "bump",
                    "risk_tier": "review",
                }
            ],
        )

    assert len(sent_emails) == 1
    tokens = _extract_tokens(sent_emails[0]["html"])
    approve_token = next(
        tok
        for tok in tokens
        if verify_email_action_token(tok, secret="split-hmac-secret")["action"] == "approve"
    )
    claims = verify_email_action_token(approve_token, secret="split-hmac-secret")
    # Token carries owner/repo slug and CI branch rather than ephemeral GitHub runner path
    assert claims["repo_path"] == "acme/payments-api"
    assert claims["git_ref"] == "feat/auth-fix"

    with (
        patch("api.routes.approvals.global_approval_gate", gate),
        patch("urllib.request.urlopen", side_effect=_fake_urlopen),
        patch("api.routes.approvals.run_workflow") as mock_local_wf,
    ):
        get_status, get_html = render_email_action_confirmation_html(approve_token)
        assert get_status == 200
        assert "PLAN-split-1" in get_html

        post_status, post_data, post_html = execute_email_action(
            token=approve_token,
            decision="approve",
            reason="Approved for CI resume",
        )

    assert post_status == 200
    assert post_data["resume_mode"] == "github_workflow_dispatch"
    assert post_data["terminal_status"] == "ci_resume_dispatched"
    assert "GitHub Actions resume workflow triggered" in post_html
    assert mock_local_wf.call_count == 0
    assert len(dispatched_workflows) == 1
    assert (
        dispatched_workflows[0]["url"]
        == "https://api.github.com/repos/acme/payments-api/actions/workflows/vulnflow.yml/dispatches"
    )
    # Dispatches against the feature branch automatically without sending undeclared inputs by default
    assert dispatched_workflows[0]["body"] == {"ref": "feat/auth-fix"}
    assert not (tmp_path / "acme" / "payments-api").exists()

    # Optional opt-in inputs mode
    monkeypatch.setenv("VULNFLOW_GITHUB_RESUME_INCLUDE_INPUTS", "true")
    opt_token = create_email_action_token(
        plan_ids=["PLAN-split-2"],
        action="approve",
        run_id="RUN-ci-split-02",
        repo_path="acme/payments-api",
        reviewer="sec@acme.example",
        git_ref="feat/auth-fix",
        secret="split-hmac-secret",
    )
    with (
        patch("api.routes.approvals.global_approval_gate", gate),
        patch("urllib.request.urlopen", side_effect=_fake_urlopen),
    ):
        opt_status, _, _ = execute_email_action(token=opt_token, decision="approve")
    assert opt_status == 200
    assert dispatched_workflows[1]["body"] == {
        "ref": "feat/auth-fix",
        "inputs": {"run_id": "RUN-ci-split-02", "plan_ids": "PLAN-split-2"},
    }


def test_approve_node_separates_previously_approved_from_auto_approved(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Previously human-approved secrets must appear under Previously Approved, never Auto-Approved."""
    from vulnflow.orchestrator.nodes import approve_node

    monkeypatch.setenv("RESEND_API_KEY", "re_test_sep_123")
    monkeypatch.setenv("VULNFLOW_NOTIFY_EMAILS", "sec@acme.example")
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "sep-hmac-secret")
    monkeypatch.setenv("VULNFLOW_NOTIFY_CHANNELS", "email")
    monkeypatch.delenv("VULNFLOW_NOTIFY_GROUP_EMAILS", raising=False)
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_SECRET_KEY", raising=False)

    gate = ApprovalGate(persistence_file=tmp_path / ".vulnflow" / "approvals.json")
    secret_plan = RemediationPlan(
        id="PLAN-sec-reused",
        finding_ids=["FND-S1"],
        root_cause_id="PKG-secret:credentials",
        action=RemediationAction.ROTATE,
        target_package="secret:credentials",
        target_version="env-var",
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
    )
    review_plan = RemediationPlan(
        id="PLAN-mongoose-new",
        finding_ids=["FND-M1"],
        root_cause_id="PKG-npm:mongoose",
        action=RemediationAction.BUMP,
        target_package="npm:mongoose",
        target_version="9.11.4",
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
    )
    gate.record_decision(
        plan_id=secret_plan.id,
        approved=True,
        reviewer="sec@acme.example",
        reviewer_group="security",
        reason="Rotated previously",
        repo_path=str(tmp_path),
    )

    state = VulnFlowState(
        run_id="RUN-sep-01",
        repo_path=str(tmp_path),
        plans=[secret_plan, review_plan],
    )
    captured_emails: List[Dict[str, Any]] = []

    class _FakeResp:
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps({"id": "re_sep_1"}).encode("utf-8")

    def _fake_urlopen(req: Any, timeout: float = 10.0) -> _FakeResp:
        captured_emails.append(json.loads(req.data.decode("utf-8")))
        return _FakeResp()

    with (
        patch("vulnflow.orchestrator.nodes.global_approval_gate", gate),
        patch("urllib.request.urlopen", side_effect=_fake_urlopen),
    ):
        approve_node(state)

    assert len(captured_emails) == 1
    html_body = captured_emails[0]["html"]
    text_body = captured_emails[0]["text"]
    assert "<strong>Previously Approved (1):</strong> secret:credentials" in html_body
    assert "<strong>Auto-Approved" not in html_body
    assert "Auto-Approved: 0 | Previously Approved: 1" in text_body


def test_builtin_server_email_action_http_endpoints(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Built-in fallback HTTP server must serve email-action GET/POST instead of SPA fallback."""
    import io
    from vulnflow.api.builtin_server import VulnFlowBuiltinHandler

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    (dist_dir / "index.html").write_text("<html><body>SPA_FALLBACK</body></html>", encoding="utf-8")

    monkeypatch.setenv("VULNFLOW_ALLOWED_REPO_ROOTS", str(tmp_path))
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "builtin-test-secret")
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_SECRET_KEY", raising=False)

    gate = ApprovalGate(persistence_file=repo_dir / ".vulnflow" / "approvals.json")
    token = create_email_action_token(
        plan_ids=["PLAN-builtin-1"],
        action="approve",
        run_id="RUN-builtin-1",
        repo_path=str(repo_dir),
        reviewer="lead@acme.com",
        reviewer_group="security",
        secret="builtin-test-secret",
    )

    class _FakeSocket:
        def __init__(self, raw_request: bytes) -> None:
            self._rfile = io.BytesIO(raw_request)
            self._wfile = io.BytesIO()

        def makefile(self, mode: str, *_args: Any, **_kwargs: Any) -> io.BytesIO:
            return self._rfile if "r" in mode else self._wfile

        def sendall(self, data: bytes) -> None:
            self._wfile.write(data)

    def _invoke(raw_request: bytes) -> tuple[int, str]:
        sock = _FakeSocket(raw_request)
        VulnFlowBuiltinHandler.dist_dir = dist_dir
        VulnFlowBuiltinHandler(sock, ("127.0.0.1", 0), None)  # type: ignore[arg-type]
        raw_resp = sock._wfile.getvalue().decode("utf-8", errors="replace")
        head, _, body = raw_resp.partition("\r\n\r\n")
        status_line = head.splitlines()[0]
        status_code = int(status_line.split(" ", 2)[1])
        return status_code, body

    with patch("api.routes.approvals.global_approval_gate", gate):
        req_get = (
            f"GET /api/approvals/email-action?token={urllib.parse.quote(token, safe='')} HTTP/1.1\r\n"
            "Host: localhost:8000\r\n\r\n"
        ).encode("utf-8")
        get_status, get_body = _invoke(req_get)
        assert get_status == 200
        assert "SPA_FALLBACK" not in get_body
        assert "Confirm Approve (1)" in get_body
        assert gate.is_approved("PLAN-builtin-1", repo_path=str(repo_dir)) is False

        form_body = urllib.parse.urlencode(
            {"token": token, "decision": "approve", "reason": "Built-in server LGTM"}
        ).encode("utf-8")
        req_post = (
            b"POST /api/approvals/email-action HTTP/1.1\r\n"
            b"Host: localhost:8000\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            + f"Content-Length: {len(form_body)}\r\n\r\n".encode("utf-8")
            + form_body
        )
        post_status, post_body = _invoke(req_post)
        assert post_status == 200
        assert "Approved 1 Plan(s)" in post_body
        assert gate.is_approved("PLAN-builtin-1", repo_path=str(repo_dir)) is True


def test_email_action_reports_unconfigured_workflow_dispatch_honestly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Never claim GitHub Actions triggered when GITHUB_TOKEN is missing or dispatch fails."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "unconfigured-hmac-secret")
    monkeypatch.setenv("VULNFLOW_GITHUB_RESUME_WORKFLOW", "vulnflow.yml")
    monkeypatch.delenv("GITHUB_PERSONAL_ACCESS_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_SECRET_KEY", raising=False)

    gate = ApprovalGate(persistence_file=tmp_path / ".vulnflow" / "approvals.json")
    token = create_email_action_token(
        plan_ids=["PLAN-unconf-1"],
        action="approve",
        run_id="RUN-unconf-1",
        repo_path="acme/payments-api",
        git_ref="main",
        reviewer="lead@acme.com",
        reviewer_group="security",
        secret="unconfigured-hmac-secret",
    )

    with (
        patch("api.routes.approvals.global_approval_gate", gate),
        patch("api.routes.approvals.github_mcp_bridge.token", None),
    ):
        post_status, post_data, post_html = execute_email_action(
            token=token,
            decision="approve",
            reason="Test missing token",
        )

    assert post_status == 200
    assert post_data["resume_mode"] == "github_workflow_dispatch_unconfigured"
    assert post_data["terminal_status"] == "approved_awaiting_ci"
    assert post_data["workflow_dispatch"]["reason"] == "missing_github_token"
    assert "GitHub Actions resume workflow triggered" not in post_html
    assert "did <strong>not</strong> start" in post_html
    assert "missing_github_token" in post_html
