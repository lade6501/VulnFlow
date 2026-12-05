"""
tests/security/test_approval_sso_auth.py
Security regression tests for SSO/OIDC approval link authentication and approver authorization.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

import pytest

from api.routes.approvals import execute_email_action, render_email_action_confirmation_html
from api.routes.auth import handle_auth_callback, handle_auth_login, handle_auth_otp_verify
from vulnflow.contracts.remediation_plan import RemediationAction, RemediationPlan, RiskTier
from vulnflow.contracts.state import VulnFlowState
from vulnflow.core.approval_tokens import create_email_action_token, is_token_consumed
from vulnflow.core.sso_auth import (
    PKCE_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    SSOConfig,
    sanitize_next_path,
)
from vulnflow.mcp_servers.notify_server import NotifyServer
from vulnflow.orchestrator.approval import ApprovalGate, save_run_state


def _b64url_json(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_id_token(claims: Dict[str, Any]) -> str:
    return f"{_b64url_json({'alg': 'RS256'})}.{_b64url_json(claims)}.sig"


def _seed_pending_repo(tmp_path: Path) -> tuple[Path, ApprovalGate, str]:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    gate = ApprovalGate(persistence_file=repo_dir / ".vulnflow" / "approvals.json")
    plan = RemediationPlan(
        id="PLAN-sso-1",
        finding_ids=["FND-1"],
        root_cause_id="PKG-npm:express",
        action=RemediationAction.BUMP,
        target_package="npm:express",
        target_version="5.0.0",
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
    )
    state = VulnFlowState(
        run_id="RUN-sso-01",
        repo_path=str(repo_dir),
        plans=[plan],
        pending_approval_plans=[plan],
        terminal_status="pending_approval",
        exit_code=10,
    )
    save_run_state(state, repo_path=str(repo_dir))
    token = create_email_action_token(
        plan_ids=["PLAN-sso-1"],
        action="approve",
        run_id="RUN-sso-01",
        repo_path=str(repo_dir),
        reviewer="sec-lead@acme.com",
        reviewer_group="security",
        secret="approval-signing-secret",
    )
    return repo_dir, gate, token


def test_copied_approval_link_requires_sso_and_hides_plan_details(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir, gate, token = _seed_pending_repo(tmp_path)
    monkeypatch.setenv("VULNFLOW_ALLOWED_REPO_ROOTS", str(tmp_path))
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "approval-signing-secret")
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_ANON_KEY", "sb_publishable_test")
    monkeypatch.setenv("VULNFLOW_SUPABASE_AUTH_PROVIDER", "google")
    monkeypatch.setenv("VULNFLOW_APPROVER_ALLOWLIST", "security=sec-lead@acme.com")

    monkeypatch.setattr(gate, "_supabase", lambda: None)
    with patch("api.routes.approvals.global_approval_gate", gate), patch(
        "api.routes.approvals.SupabaseStore.from_env", return_value=None
    ):
        get_status, get_html = render_email_action_confirmation_html(token, headers={})
        assert get_status == 401
        assert "Sign in with GOOGLE" in get_html
        assert "PLAN-sso-1" not in get_html
        assert "npm:express" not in get_html
        assert "Confirm Approve" not in get_html

        post_status, post_data, _ = execute_email_action(
            token=token,
            decision="approve",
            headers={},
        )
        assert post_status == 401
        assert "SSO sign-in is required" in post_data["error"]
        assert gate.is_approved("PLAN-sso-1", repo_path=str(repo_dir)) is False
        assert is_token_consumed(
            "missing", repo_path=str(repo_dir)
        ) is False


def test_supabase_google_pkce_flow_authorizes_valid_approver_and_blocks_attacker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir, gate, token = _seed_pending_repo(tmp_path)
    monkeypatch.setenv("VULNFLOW_ALLOWED_REPO_ROOTS", str(tmp_path))
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "approval-signing-secret")
    monkeypatch.setenv("VULNFLOW_AUTH_SESSION_SECRET", "session-secret-xyz")
    monkeypatch.setenv("VULNFLOW_UI_BASE_URL", "https://vulnflow.acme.internal")
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_ANON_KEY", "sb_publishable_test")
    monkeypatch.setenv("VULNFLOW_SUPABASE_AUTH_PROVIDER", "google")
    monkeypatch.setenv("VULNFLOW_APPROVER_ALLOWLIST", "security=sec-lead@acme.com")

    def _login_as(email: str, *, verified: bool = True) -> str:
        next_url = f"/api/approvals/email-action?token={urllib.parse.quote(token, safe='')}"
        login_resp = handle_auth_login(next_path=next_url, provider=None, headers={})
        assert login_resp.status_code == 302
        location = dict(login_resp.headers)["Location"]
        assert location.startswith("https://example.supabase.co/auth/v1/authorize?")
        parsed_loc = urllib.parse.urlparse(location)
        loc_params = urllib.parse.parse_qs(parsed_loc.query)
        assert loc_params["provider"] == ["google"]
        redirect_to = urllib.parse.urlparse(loc_params["redirect_to"][0])
        state_val = urllib.parse.parse_qs(redirect_to.query)["state"][0]
        pkce_cookie = dict(login_resp.headers)["Set-Cookie"].split("=", 1)[1].split(";", 1)[0]

        def _fake_http(method: str, url: str, **_kwargs: Any) -> tuple[int, Any]:
            if url.endswith("/auth/v1/token?grant_type=pkce"):
                return 200, {"access_token": f"sb-tok-{email}"}
            if url.endswith("/auth/v1/user"):
                return 200, {
                    "id": f"uid-{email}",
                    "email": email,
                    "email_confirmed_at": "2026-12-01T00:00:00Z" if verified else None,
                    "app_metadata": {"provider": "google"},
                    "user_metadata": {"full_name": "Reviewer"},
                }
            raise AssertionError(f"Unexpected auth URL: {method} {url}")

        with patch("vulnflow.core.sso_auth._http_json", side_effect=_fake_http):
            cb_resp = handle_auth_callback(
                code="auth-code-123",
                state=state_val,
                error="",
                headers={"cookie": f"{PKCE_COOKIE_NAME}={pkce_cookie}"},
            )
        assert cb_resp.status_code == 302
        set_cookies = [val for name, val in cb_resp.headers if name == "Set-Cookie"]
        session_hdr = next(c for c in set_cookies if c.startswith(f"{SESSION_COOKIE_NAME}="))
        return session_hdr.split("=", 1)[1].split(";", 1)[0]

    attacker_cookie = _login_as("attacker@acme.com")
    approver_cookie = _login_as("sec-lead@acme.com")

    class _FakeSupabaseConsume:
        def __init__(self) -> None:
            from types import SimpleNamespace

            self.config = SimpleNamespace(organization_slug="acme", required=False)
            self.used: set[str] = set()

        def list_pending(self, _repo_path: str | None = None) -> List[Dict[str, Any]]:
            return []

        def list_runs(self, limit: int = 50, repo_path: str | None = None) -> List[Dict[str, Any]]:
            return []

        def check_approver(self, *, email: str, approver_group: str, repo_path: str | None = None) -> bool | None:
            return None  # Fall back to allowlist

        def is_email_token_consumed(self, jti: str) -> bool:
            return jti in self.used

        def consume_email_token(self, *, jti: str, exp: int, run_id: str | None = None, consumed_by_email: str | None = None) -> bool:
            if jti in self.used:
                return False
            self.used.add(jti)
            return True

    fake_store = _FakeSupabaseConsume()
    monkeypatch.setattr(gate, "_supabase", lambda: None)

    with (
        patch("api.routes.approvals.global_approval_gate", gate),
        patch("api.routes.approvals.SupabaseStore.from_env", return_value=fake_store),
    ):
        # Attacker with copied link is rejected 403 and MUST NOT burn the single-use token
        att_get, _ = render_email_action_confirmation_html(
            token, headers={"cookie": f"{SESSION_COOKIE_NAME}={attacker_cookie}"}
        )
        assert att_get == 403

        att_post, att_data, _ = execute_email_action(
            token=token,
            decision="approve",
            headers={"cookie": f"{SESSION_COOKIE_NAME}={attacker_cookie}"},
        )
        assert att_post == 403
        assert "was issued for sec-lead@acme.com" in att_data["error"]
        assert gate.is_approved("PLAN-sso-1", repo_path=str(repo_dir)) is False
        assert fake_store.used == set()

        # Legitimate approver succeeds and token cannot be replayed
        ok_get, ok_html = render_email_action_confirmation_html(
            token, headers={"cookie": f"{SESSION_COOKIE_NAME}={approver_cookie}"}
        )
        assert ok_get == 200
        assert "sec-lead@acme.com" in ok_html
        assert "supabase:google" in ok_html

        ok_post, ok_data, _ = execute_email_action(
            token=token,
            decision="approve",
            reason="Verified by security lead",
            headers={"cookie": f"{SESSION_COOKIE_NAME}={approver_cookie}"},
        )
        assert ok_post == 200
        assert ok_data["reviewer"] == "sec-lead@acme.com"
        assert gate.is_approved("PLAN-sso-1", repo_path=str(repo_dir)) is True

        replay_post, _, _ = execute_email_action(
            token=token,
            decision="approve",
            headers={"cookie": f"{SESSION_COOKIE_NAME}={approver_cookie}"},
        )
        assert replay_post == 409


def test_supabase_otp_fallback_and_generic_enterprise_oidc(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir, gate, _ = _seed_pending_repo(tmp_path)
    monkeypatch.setenv("VULNFLOW_ALLOWED_REPO_ROOTS", str(tmp_path))
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "approval-signing-secret")
    monkeypatch.setenv("VULNFLOW_AUTH_SESSION_SECRET", "session-secret-oidc")
    monkeypatch.setenv("VULNFLOW_UI_BASE_URL", "https://vulnflow.acme.internal")

    # 1. Supabase Email OTP verification sets session cookie and preserves next redirect
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_ANON_KEY", "sb_publishable_test")
    monkeypatch.setenv("VULNFLOW_SUPABASE_AUTH_PROVIDER", "otp")

    def _fake_otp_http(method: str, url: str, **_kwargs: Any) -> tuple[int, Any]:
        if url.endswith("/auth/v1/verify"):
            return 200, {"access_token": "otp-jwt"}
        if url.endswith("/auth/v1/user"):
            return 200, {"id": "u-otp", "email": "sec-lead@acme.com", "email_confirmed_at": "2026-12-01T00:00:00Z"}
        raise AssertionError(url)

    otp_body = urllib.parse.urlencode(
        {"email": "sec-lead@acme.com", "code": "654321", "next": "/#/approval"}
    ).encode("utf-8")
    with patch("vulnflow.core.sso_auth._http_json", side_effect=_fake_otp_http):
        otp_resp = handle_auth_otp_verify(
            otp_body, {"content-type": "application/x-www-form-urlencoded"}
        )
    assert otp_resp.status_code == 302
    assert dict(otp_resp.headers)["Location"] == "/#/approval"

    # 2. Switch purely by config to direct Enterprise OIDC (Google OAuth / Okta / Entra ID)
    monkeypatch.setenv("VULNFLOW_APPROVAL_AUTH_MODE", "oidc")
    monkeypatch.setenv("VULNFLOW_OIDC_ISSUER", "https://idp.corp.example")
    monkeypatch.setenv("VULNFLOW_OIDC_CLIENT_ID", "vulnflow-web")
    monkeypatch.setenv("VULNFLOW_OIDC_CLIENT_SECRET", "oidc-secret")

    group_token = create_email_action_token(
        plan_ids=["PLAN-sso-1"],
        action="approve",
        run_id="RUN-sso-01",
        repo_path=str(repo_dir),
        reviewer="security-approver",
        reviewer_group="security",
        secret="approval-signing-secret",
    )

    def _oidc_flow(email: str, groups: List[str], *, verified: bool = True) -> str:
        def _fake_oidc_http(method: str, url: str, **kwargs: Any) -> tuple[int, Any]:
            if url.endswith("/.well-known/openid-configuration"):
                return 200, {
                    "issuer": "https://idp.corp.example",
                    "authorization_endpoint": "https://idp.corp.example/oauth2/authorize",
                    "token_endpoint": "https://idp.corp.example/oauth2/token",
                    "userinfo_endpoint": "https://idp.corp.example/oauth2/userinfo",
                }
            raise AssertionError(url)

        with patch("vulnflow.core.sso_auth._http_json", side_effect=_fake_oidc_http):
            login_resp = handle_auth_login(next_path="/#/approval", provider=None, headers={})
        loc = dict(login_resp.headers)["Location"]
        q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
        state_val = q["state"][0]
        nonce_val = q["nonce"][0]
        pkce_cookie = dict(login_resp.headers)["Set-Cookie"].split("=", 1)[1].split(";", 1)[0]

        id_tok = _make_id_token(
            {
                "iss": "https://idp.corp.example",
                "aud": "vulnflow-web",
                "sub": f"sub-{email}",
                "nonce": nonce_val,
                "exp": int(time.time()) + 300,
                "email": email,
                "email_verified": verified,
                "groups": groups,
            }
        )

        def _fake_cb_http(method: str, url: str, **_kwargs: Any) -> tuple[int, Any]:
            if url.endswith("/.well-known/openid-configuration"):
                return 200, {
                    "issuer": "https://idp.corp.example",
                    "authorization_endpoint": "https://idp.corp.example/oauth2/authorize",
                    "token_endpoint": "https://idp.corp.example/oauth2/token",
                    "userinfo_endpoint": "https://idp.corp.example/oauth2/userinfo",
                }
            if url.endswith("/oauth2/token"):
                return 200, {"access_token": "oidc-access", "id_token": id_tok}
            if url.endswith("/oauth2/userinfo"):
                return 200, {
                    "sub": f"sub-{email}",
                    "email": email,
                    "email_verified": verified,
                    "groups": groups,
                }
            raise AssertionError(url)

        with patch("vulnflow.core.sso_auth._http_json", side_effect=_fake_cb_http):
            cb = handle_auth_callback(
                code="oidc-code",
                state=state_val,
                error="",
                headers={"cookie": f"{PKCE_COOKIE_NAME}={pkce_cookie}"},
            )
        assert cb.status_code == 302
        sess = next(v for k, v in cb.headers if k == "Set-Cookie" and v.startswith(f"{SESSION_COOKIE_NAME}="))
        return sess.split("=", 1)[1].split(";", 1)[0]

    eng_cookie = _oidc_flow("dev@acme.com", ["engineering"])
    sec_cookie = _oidc_flow("alice@acme.com", ["security"])

    monkeypatch.setattr(gate, "_supabase", lambda: None)
    with (
        patch("api.routes.approvals.global_approval_gate", gate),
        patch("api.routes.approvals.SupabaseStore.from_env", return_value=None),
    ):
        denied_status, _, _ = execute_email_action(
            token=group_token,
            decision="approve",
            headers={"cookie": f"{SESSION_COOKIE_NAME}={eng_cookie}"},
        )
        assert denied_status == 403

        ok_status, ok_data, _ = execute_email_action(
            token=group_token,
            decision="approve",
            headers={"cookie": f"{SESSION_COOKIE_NAME}={sec_cookie}"},
        )
        assert ok_status == 200
        assert ok_data["reviewer"] == "alice@acme.com"


def test_open_redirect_state_csrf_production_fail_closed_and_api_reviewer_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.main import app

    assert sanitize_next_path("https://evil.example/phish") == "/#/approval"
    assert sanitize_next_path("//evil.example") == "/#/approval"
    assert sanitize_next_path("/api/approvals/email-action?token=abc") == "/api/approvals/email-action?token=abc"

    # Production refuses disabled/unconfigured SSO
    monkeypatch.setenv("VULNFLOW_ENV", "production")
    monkeypatch.setenv("VULNFLOW_APPROVAL_AUTH_MODE", "disabled")
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("VULNFLOW_OIDC_ISSUER", raising=False)
    cfg = SSOConfig.from_env()
    assert cfg.required is True
    assert cfg.backend == "unconfigured"

    # CSRF state mismatch rejected
    monkeypatch.setenv("VULNFLOW_ENV", "development")
    monkeypatch.setenv("VULNFLOW_APPROVAL_AUTH_MODE", "supabase")
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_ANON_KEY", "sb_pub")
    monkeypatch.setenv("VULNFLOW_AUTH_SESSION_SECRET", "session-secret-csrf")
    monkeypatch.setenv("VULNFLOW_SUPABASE_AUTH_PROVIDER", "google")
    login_resp = handle_auth_login(next_path="/#/approval", provider=None, headers={})
    pkce_cookie = dict(login_resp.headers)["Set-Cookie"].split("=", 1)[1].split(";", 1)[0]
    bad_cb = handle_auth_callback(
        code="code-1",
        state="tampered-state",
        error="",
        headers={"cookie": f"{PKCE_COOKIE_NAME}={pkce_cookie}"},
    )
    assert bad_cb.status_code == 401

    # API POST /api/approvals/{plan_id} binds reviewer to verified Bearer JWT identity
    repo_dir, gate, _ = _seed_pending_repo(tmp_path)
    monkeypatch.setenv("VULNFLOW_ALLOWED_REPO_ROOTS", str(tmp_path))
    monkeypatch.setenv("VULNFLOW_APPROVER_ALLOWLIST", "security=alice@acme.com")

    async def _post_approval(auth_hdr: str, reviewer_claim: str) -> tuple[int, Dict[str, Any]]:
        payload = json.dumps(
            {
                "approved": True,
                "reviewer": reviewer_claim,
                "reviewer_group": "security",
                "reason": "LGTM",
                "repo_path": str(repo_dir),
                "resume": False,
            }
        ).encode("utf-8")
        sent: List[Dict[str, Any]] = []
        sent_body = False

        async def _recv() -> Dict[str, Any]:
            nonlocal sent_body
            if sent_body:
                return {"type": "http.request", "body": b"", "more_body": False}
            sent_body = True
            return {"type": "http.request", "body": payload, "more_body": False}

        async def _send(msg: Dict[str, Any]) -> None:
            sent.append(msg)

        await app(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/approvals/PLAN-sso-1",
                "query_string": b"",
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"authorization", auth_hdr.encode("utf-8")),
                ],
            },
            _recv,
            _send,
        )
        status = next(m["status"] for m in sent if m["type"] == "http.response.start")
        body = json.loads(b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body"))
        return status, body

    def _fake_bearer(_method: str, _url: str, **kwargs: Any) -> tuple[int, Any]:
        tok = kwargs.get("headers", {}).get("Authorization", "")
        if tok == "Bearer jwt-alice":
            return 200, {"id": "u-alice", "email": "alice@acme.com", "email_confirmed_at": "2026-12-01T00:00:00Z"}
        return 401, {"error": "bad token"}

    monkeypatch.setattr(gate, "_supabase", lambda: None)
    with (
        patch("vulnflow.core.sso_auth._http_json", side_effect=_fake_bearer),
        patch("api.routes.approvals.global_approval_gate", gate),
        patch("api.routes.approvals.SupabaseStore.from_env", return_value=None),
    ):
        status_ok, resp_ok = asyncio.run(_post_approval("Bearer jwt-alice", "spoofed-vp@acme.com"))
        assert status_ok == 200
        assert resp_ok["reviewer"] == "alice@acme.com"


def test_notify_server_issues_per_recipient_tokens_for_multi_member_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: List[Dict[str, Any]] = []

    class _FakeResp:
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps({"id": "re_1"}).encode("utf-8")

    def _fake_urlopen(req: Any, timeout: float = 10.0) -> _FakeResp:
        sent.append(json.loads(req.data.decode("utf-8")))
        return _FakeResp()

    monkeypatch.setenv("RESEND_API_KEY", "re_test_multi")
    monkeypatch.setenv("VULNFLOW_NOTIFY_GROUP_EMAILS", "security=sec1@acme.com;sec2@acme.com")
    monkeypatch.setenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "multi-secret")
    monkeypatch.setenv("VULNFLOW_NOTIFY_CHANNELS", "email")

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        NotifyServer().send_run_digest(
            run_id="RUN-multi",
            repo="acme/app",
            approved_plans=[],
            pending_plans=[
                {
                    "id": "PLAN-m1",
                    "target_package": "npm:express",
                    "target_version": "5.0.0",
                    "action": "bump",
                    "risk_tier": "review",
                }
            ],
        )

    assert len(sent) == 2
    assert sent[0]["to"] == ["sec1@acme.com"]
    assert sent[1]["to"] == ["sec2@acme.com"]
    assert sent[0]["html"] != sent[1]["html"]
