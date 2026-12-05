"""
api/routes/auth.py
Configurable SSO/OIDC authentication routes for Supabase Auth and Enterprise IdPs.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional
from urllib.parse import parse_qs, quote

from api.routes.html_views import (
    render_action_page,
    render_otp_verify_page,
    render_status_paragraph,
)

from vulnflow.core.sso_auth import (
    PKCE_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    SSOAuthError,
    SSOConfig,
    build_login_redirect,
    complete_oauth_callback,
    create_session_cookie_value,
    format_set_cookie,
    parse_cookies,
    resolve_authenticated_user,
    sanitize_next_path,
    send_supabase_email_otp,
    verify_supabase_email_otp,
)


@dataclass
class AuthHttpResponse:
    """Server-agnostic HTTP response emitted by auth route handlers."""

    status_code: int
    body: bytes
    content_type: str = "application/json; charset=utf-8"
    headers: List[tuple[str, str]] = field(default_factory=list)


def _json_response(
    status_code: int,
    payload: Dict[str, Any],
    headers: Optional[List[tuple[str, str]]] = None,
) -> AuthHttpResponse:
    return AuthHttpResponse(
        status_code=status_code,
        body=json.dumps(payload).encode("utf-8"),
        content_type="application/json; charset=utf-8",
        headers=list(headers or []),
    )


def _auth_error_page(title: str, message: str) -> bytes:
    return render_action_page(
        title,
        render_status_paragraph(message, tone="error"),
        eyebrow="VulnFlow Identity Verification",
        max_width="520px",
    ).encode("utf-8")


def _infer_base_url(headers: Mapping[str, str], cfg: SSOConfig) -> str:
    # Prefer explicitly configured public base URL to avoid Host header injection.
    if cfg.public_base_url:
        return cfg.public_base_url
    host = headers.get("host", "").strip()
    if host:
        return f"http://{host}"
    return "http://localhost:8000"


def handle_auth_session(headers: Mapping[str, str]) -> AuthHttpResponse:
    """Return current SSO configuration and authenticated user summary."""
    cfg = SSOConfig.from_env()
    user = resolve_authenticated_user(dict(headers), config=cfg)
    login_method = cfg.supabase_login_method if cfg.backend == "supabase" else cfg.backend
    return _json_response(
        200,
        {
            "authenticated": user is not None,
            "required": cfg.required,
            "mode": cfg.mode,
            "backend": cfg.backend,
            "login_method": login_method,
            "user": user.to_dict() if user else None,
        },
    )


def handle_auth_login(
    *,
    next_path: Optional[str],
    provider: Optional[str],
    headers: Mapping[str, str],
) -> AuthHttpResponse:
    """Initiate PKCE OAuth/OIDC/SAML redirect to Supabase Auth or Enterprise IdP."""
    cfg = SSOConfig.from_env()
    base_url = _infer_base_url(headers, cfg)
    try:
        redirect_url, pkce_cookie = build_login_redirect(
            next_path=next_path,
            provider_override=provider,
            callback_base_url=base_url,
            config=cfg,
        )
    except SSOAuthError as exc:
        if "accept" in {k.lower() for k in headers} and "application/json" in headers.get("accept", "").lower():
            return _json_response(exc.status_code, {"error": str(exc)})
        return AuthHttpResponse(
            status_code=exc.status_code,
            body=_auth_error_page("SSO Sign-In Unavailable", str(exc)),
            content_type="text/html; charset=utf-8",
        )

    cookie_hdr = format_set_cookie(
        PKCE_COOKIE_NAME,
        pkce_cookie,
        max_age=600,
        base_url=base_url,
    )
    return AuthHttpResponse(
        status_code=302,
        body=b"",
        content_type="text/plain; charset=utf-8",
        headers=[("Location", redirect_url), ("Set-Cookie", cookie_hdr)],
    )


def handle_auth_callback(
    *,
    code: str,
    state: str,
    error: str,
    headers: Mapping[str, str],
) -> AuthHttpResponse:
    """Handle IdP callback, establish signed HttpOnly session cookie, and redirect safely."""
    cfg = SSOConfig.from_env()
    base_url = _infer_base_url(headers, cfg)
    if error:
        return AuthHttpResponse(
            status_code=401,
            body=_auth_error_page("SSO Sign-In Failed", f"Identity provider error: {error}"),
            content_type="text/html; charset=utf-8",
        )
    lower_headers = {k.lower(): v for k, v in headers.items()}
    cookies = parse_cookies(lower_headers.get("cookie"))
    try:
        user, next_path = complete_oauth_callback(
            code=code,
            state=state,
            pkce_cookie=cookies.get(PKCE_COOKIE_NAME),
            callback_base_url=base_url,
            config=cfg,
        )
    except SSOAuthError as exc:
        return AuthHttpResponse(
            status_code=exc.status_code,
            body=_auth_error_page("SSO Verification Failed", str(exc)),
            content_type="text/html; charset=utf-8",
        )

    session_val = create_session_cookie_value(user, config=cfg)
    set_session = format_set_cookie(
        SESSION_COOKIE_NAME,
        session_val,
        max_age=cfg.session_ttl_seconds,
        base_url=base_url,
    )
    clear_pkce = format_set_cookie(PKCE_COOKIE_NAME, "", max_age=0, base_url=base_url)
    safe_next = sanitize_next_path(next_path)
    return AuthHttpResponse(
        status_code=302,
        body=b"",
        content_type="text/plain; charset=utf-8",
        headers=[
            ("Location", safe_next),
            ("Set-Cookie", set_session),
            ("Set-Cookie", clear_pkce),
        ],
    )


def handle_auth_logout(headers: Mapping[str, str]) -> AuthHttpResponse:
    """Clear the VulnFlow SSO session cookie."""
    cfg = SSOConfig.from_env()
    base_url = _infer_base_url(headers, cfg)
    clear_session = format_set_cookie(SESSION_COOKIE_NAME, "", max_age=0, base_url=base_url)
    return _json_response(200, {"status": "logged_out"}, headers=[("Set-Cookie", clear_session)])


def _parse_body_fields(raw_body: bytes, content_type: str) -> tuple[Dict[str, Any], bool]:
    ctype = (content_type or "").lower()
    if "application/json" in ctype:
        data = json.loads(raw_body.decode("utf-8") or "{}")
        return (data if isinstance(data, dict) else {}), True
    form = parse_qs(raw_body.decode("utf-8", errors="replace"))
    return {k: v[0] for k, v in form.items() if v}, False


def handle_auth_otp_send(raw_body: bytes, headers: Mapping[str, str]) -> AuthHttpResponse:
    """Send a Supabase Auth email OTP code for step-up approver verification."""
    cfg = SSOConfig.from_env()
    lower_headers = {k.lower(): v for k, v in headers.items()}
    try:
        fields, is_json = _parse_body_fields(raw_body, lower_headers.get("content-type", ""))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _json_response(422, {"error": str(exc)})

    wants_json = is_json or "application/json" in lower_headers.get("accept", "").lower()
    email = str(fields.get("email") or "").strip().lower()
    next_path = sanitize_next_path(str(fields.get("next") or "/#/approval"))
    try:
        res = send_supabase_email_otp(email, config=cfg)
    except SSOAuthError as exc:
        if wants_json:
            return _json_response(exc.status_code, {"error": str(exc)})
        return AuthHttpResponse(
            status_code=exc.status_code,
            body=render_otp_verify_page(email=email, next_path=next_path, error=str(exc)),
            content_type="text/html; charset=utf-8",
        )

    if wants_json:
        return _json_response(200, res)
    return AuthHttpResponse(
        status_code=200,
        body=render_otp_verify_page(
            email=email,
            next_path=next_path,
            notice=f"Verification code sent to {email}. Enter it below to continue.",
        ),
        content_type="text/html; charset=utf-8",
    )


def handle_auth_otp_verify(raw_body: bytes, headers: Mapping[str, str]) -> AuthHttpResponse:
    """Verify a Supabase Auth email OTP code and set the signed session cookie."""
    cfg = SSOConfig.from_env()
    lower_headers = {k.lower(): v for k, v in headers.items()}
    base_url = _infer_base_url(lower_headers, cfg)
    try:
        fields, is_json = _parse_body_fields(raw_body, lower_headers.get("content-type", ""))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _json_response(422, {"error": str(exc)})

    wants_json = is_json or "application/json" in lower_headers.get("accept", "").lower()
    email = str(fields.get("email") or "").strip().lower()
    code = str(fields.get("code") or fields.get("token") or "").strip()
    next_path = sanitize_next_path(str(fields.get("next") or "/#/approval"))

    try:
        user = verify_supabase_email_otp(email, code, config=cfg)
    except SSOAuthError as exc:
        if wants_json:
            return _json_response(exc.status_code, {"error": str(exc)})
        return AuthHttpResponse(
            status_code=exc.status_code,
            body=render_otp_verify_page(email=email, next_path=next_path, error=str(exc)),
            content_type="text/html; charset=utf-8",
        )

    session_val = create_session_cookie_value(user, config=cfg)
    set_session = format_set_cookie(
        SESSION_COOKIE_NAME,
        session_val,
        max_age=cfg.session_ttl_seconds,
        base_url=base_url,
    )
    if wants_json:
        return _json_response(
            200,
            {"authenticated": True, "user": user.to_dict()},
            headers=[("Set-Cookie", set_session)],
        )
    return AuthHttpResponse(
        status_code=302,
        body=b"",
        content_type="text/plain; charset=utf-8",
        headers=[("Location", next_path), ("Set-Cookie", set_session)],
    )


def auth_login_url(next_path: str, provider: Optional[str] = None) -> str:
    """Helper building an internal /api/auth/login path preserving the return URL."""
    safe_next = sanitize_next_path(next_path)
    query = f"next={quote(safe_next, safe='')}"
    if provider:
        query += f"&provider={quote(provider, safe='')}"
    return f"/api/auth/login?{query}"
