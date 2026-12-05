"""
src/vulnflow/core/sso_auth.py
Configurable SSO/OIDC authentication, session signing, and approver authorization.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

logger = logging.getLogger("vulnflow.core.sso_auth")

SESSION_COOKIE_NAME = "vulnflow_session"
PKCE_COOKIE_NAME = "vulnflow_pkce"

_EPHEMERAL_SESSION_SECRET = secrets.token_urlsafe(32)
_DISCOVERY_CACHE: Dict[str, tuple[float, Dict[str, Any]]] = {}
_DISCOVERY_TTL_SECONDS = 300.0


class SSOAuthError(ValueError):
    """Raised when SSO configuration, token exchange, or session verification fails."""

    def __init__(self, message: str, *, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class AuthenticatedUser:
    """Verified human identity returned by Supabase Auth or an enterprise OIDC IdP."""

    user_id: str
    email: str
    email_verified: bool
    provider: str
    name: Optional[str] = None
    groups: List[str] = field(default_factory=list)
    issued_at: int = 0
    expires_at: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "user_id": self.user_id,
            "email": self.email,
            "email_verified": self.email_verified,
            "provider": self.provider,
            "name": self.name,
            "groups": list(self.groups),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class SSOConfig:
    """Environment-driven configuration for Supabase Auth and Enterprise OIDC SSO."""

    env: str
    mode: str  # auto | supabase | oidc | disabled
    backend: str  # supabase | oidc | disabled | unconfigured
    required: bool
    public_base_url: str
    session_secret: str
    session_ttl_seconds: int
    require_verified_email: bool
    # Supabase Auth settings
    supabase_url: str = ""
    supabase_api_key: str = ""
    supabase_login_method: str = "otp"  # otp | google | github | azure | okta | sso | ...
    supabase_sso_domain: str = ""
    supabase_sso_provider_id: str = ""
    # Generic Enterprise OIDC settings (Google OAuth, Okta, Entra ID, Keycloak, Auth0)
    oidc_issuer: str = ""
    oidc_auth_url: str = ""
    oidc_token_url: str = ""
    oidc_userinfo_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid email profile"
    oidc_groups_claim: str = "groups"
    # Approver authorization rules
    group_allowlist: Dict[str, frozenset[str]] = field(default_factory=dict)
    global_allowlist: frozenset[str] = field(default_factory=frozenset)
    allowed_domains: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_env(cls) -> SSOConfig:
        env = os.getenv("VULNFLOW_ENV", "development").strip().lower() or "development"
        raw_mode = os.getenv("VULNFLOW_APPROVAL_AUTH_MODE", "auto").strip().lower() or "auto"
        if raw_mode not in {"auto", "supabase", "oidc", "disabled"}:
            raw_mode = "auto"

        supabase_url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
        supabase_api_key = (
            os.getenv("SUPABASE_ANON_KEY", "").strip()
            or os.getenv("SUPABASE_PUBLISHABLE_KEY", "").strip()
            or os.getenv("SUPABASE_KEY", "").strip()
            or os.getenv("SUPABASE_SECRET_KEY", "").strip()
            or os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
        )
        supabase_auth_flag = os.getenv("VULNFLOW_SUPABASE_AUTH_ENABLED", "true").strip().lower()
        supabase_configured = bool(supabase_url and supabase_api_key) and supabase_auth_flag not in {
            "0",
            "false",
            "no",
            "off",
        }
        supabase_login_method = (
            os.getenv("VULNFLOW_SUPABASE_AUTH_PROVIDER", "").strip().lower() or "otp"
        )
        supabase_sso_domain = os.getenv("VULNFLOW_AUTH_SSO_DOMAIN", "").strip().lower()
        supabase_sso_provider_id = os.getenv("VULNFLOW_AUTH_SSO_PROVIDER_ID", "").strip()

        oidc_issuer = os.getenv("VULNFLOW_OIDC_ISSUER", "").strip().rstrip("/")
        oidc_auth_url = os.getenv("VULNFLOW_OIDC_AUTH_URL", "").strip()
        oidc_token_url = os.getenv("VULNFLOW_OIDC_TOKEN_URL", "").strip()
        oidc_userinfo_url = os.getenv("VULNFLOW_OIDC_USERINFO_URL", "").strip()
        oidc_client_id = os.getenv("VULNFLOW_OIDC_CLIENT_ID", "").strip()
        oidc_client_secret = os.getenv("VULNFLOW_OIDC_CLIENT_SECRET", "").strip()
        oidc_scopes = os.getenv("VULNFLOW_OIDC_SCOPES", "openid email profile").strip() or "openid email profile"
        oidc_groups_claim = os.getenv("VULNFLOW_OIDC_GROUPS_CLAIM", "groups").strip() or "groups"
        oidc_configured = bool(oidc_client_id and (oidc_issuer or (oidc_auth_url and oidc_token_url)))

        explicit_provider = os.getenv("VULNFLOW_AUTH_PROVIDER", "auto").strip().lower() or "auto"

        backend = "disabled"
        required = False
        if raw_mode == "disabled":
            if env == "production":
                backend = "unconfigured"
                required = True
            else:
                backend = "disabled"
                required = False
        elif raw_mode == "oidc":
            required = True
            backend = "oidc" if oidc_configured else "unconfigured"
        elif raw_mode == "supabase":
            required = True
            backend = "supabase" if supabase_configured else "unconfigured"
        else:  # auto
            if explicit_provider == "oidc" or (explicit_provider == "auto" and oidc_configured):
                backend = "oidc" if oidc_configured else "unconfigured"
                required = True
            elif explicit_provider == "supabase" or (explicit_provider == "auto" and supabase_configured):
                backend = "supabase" if supabase_configured else "unconfigured"
                required = True
            elif env == "production":
                backend = "unconfigured"
                required = True
            else:
                backend = "disabled"
                required = False

        public_base_url = (
            os.getenv("VULNFLOW_UI_BASE_URL", "").strip()
            or os.getenv("VULNFLOW_PUBLIC_URL", "").strip()
            or "http://localhost:8000"
        ).rstrip("/")

        session_secret = (
            os.getenv("VULNFLOW_AUTH_SESSION_SECRET", "").strip()
            or os.getenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "").strip()
        )
        if not session_secret and env != "production":
            session_secret = _EPHEMERAL_SESSION_SECRET

        try:
            session_ttl = max(60, int(os.getenv("VULNFLOW_AUTH_SESSION_TTL_SECONDS", "3600")))
        except ValueError:
            session_ttl = 3600

        require_verified_email = os.getenv(
            "VULNFLOW_AUTH_REQUIRE_VERIFIED_EMAIL", "true"
        ).strip().lower() not in {"0", "false", "no", "off"}

        group_allowlist, global_allowlist = _parse_approver_allowlists()
        allowed_domains = frozenset(
            dom.strip().lower().lstrip("@")
            for dom in os.getenv("VULNFLOW_ALLOWED_APPROVER_DOMAINS", "").split(",")
            if dom.strip()
        )

        return cls(
            env=env,
            mode=raw_mode,
            backend=backend,
            required=required,
            public_base_url=public_base_url,
            session_secret=session_secret,
            session_ttl_seconds=session_ttl,
            require_verified_email=require_verified_email,
            supabase_url=supabase_url,
            supabase_api_key=supabase_api_key,
            supabase_login_method=supabase_login_method,
            supabase_sso_domain=supabase_sso_domain,
            supabase_sso_provider_id=supabase_sso_provider_id,
            oidc_issuer=oidc_issuer,
            oidc_auth_url=oidc_auth_url,
            oidc_token_url=oidc_token_url,
            oidc_userinfo_url=oidc_userinfo_url,
            oidc_client_id=oidc_client_id,
            oidc_client_secret=oidc_client_secret,
            oidc_scopes=oidc_scopes,
            oidc_groups_claim=oidc_groups_claim,
            group_allowlist=group_allowlist,
            global_allowlist=global_allowlist,
            allowed_domains=allowed_domains,
        )


def _parse_group_email_mapping(raw: str) -> tuple[Dict[str, set[str]], set[str]]:
    groups: Dict[str, set[str]] = {}
    globals_set: set[str] = set()
    clean = raw.strip()
    if not clean:
        return groups, globals_set
    if clean.startswith("{"):
        try:
            loaded = json.loads(clean)
            if isinstance(loaded, dict):
                for grp, val in loaded.items():
                    grp_key = str(grp).strip().lower()
                    items = val if isinstance(val, list) else str(val).replace(";", ",").split(",")
                    emails = {str(e).strip().lower() for e in items if "@" in str(e)}
                    if grp_key and emails:
                        groups.setdefault(grp_key, set()).update(emails)
                return groups, globals_set
        except Exception:
            return groups, globals_set
    for entry in clean.split(","):
        part = entry.strip()
        if not part:
            continue
        if "=" in part:
            grp, addrs = part.split("=", 1)
            grp_key = grp.strip().lower()
            emails = {e.strip().lower() for e in addrs.replace(";", " ").split() if "@" in e}
            if grp_key and emails:
                groups.setdefault(grp_key, set()).update(emails)
        elif "@" in part:
            globals_set.add(part.lower())
    return groups, globals_set


def _parse_approver_allowlists() -> tuple[Dict[str, frozenset[str]], frozenset[str]]:
    groups: Dict[str, set[str]] = {}
    globals_set: set[str] = set()
    for env_name in ("VULNFLOW_APPROVER_ALLOWLIST", "VULNFLOW_NOTIFY_GROUP_EMAILS"):
        g_map, g_set = _parse_group_email_mapping(os.getenv(env_name, ""))
        for k, v in g_map.items():
            groups.setdefault(k, set()).update(v)
        globals_set.update(g_set)

    for addr in os.getenv("VULNFLOW_NOTIFY_EMAILS", "").split(","):
        clean = addr.strip().lower()
        if "@" in clean:
            globals_set.add(clean)

    frozen_groups = {k: frozenset(v) for k, v in groups.items()}
    return frozen_groups, frozenset(globals_set)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padding = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode((raw + padding).encode("ascii"))


def _sign_token(payload: Dict[str, Any], secret: str) -> str:
    if not secret:
        raise SSOAuthError("Session signing secret is not configured", status_code=503)
    body = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64url_encode(sig)}"


def _verify_signed_token(token: str, secret: str) -> Dict[str, Any]:
    if not secret:
        raise SSOAuthError("Session signing secret is not configured", status_code=503)
    if not token or "." not in token:
        raise SSOAuthError("Malformed session token")
    body, sig_b64 = token.split(".", 1)
    expected = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    try:
        supplied = _b64url_decode(sig_b64)
    except Exception as exc:
        raise SSOAuthError("Malformed session signature") from exc
    if not hmac.compare_digest(supplied, expected):
        raise SSOAuthError("Invalid session signature")
    try:
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
    except Exception as exc:
        raise SSOAuthError("Corrupt session payload") from exc
    if not isinstance(payload, dict):
        raise SSOAuthError("Invalid session payload")
    if int(payload.get("exp", 0)) <= int(time.time()):
        raise SSOAuthError("Session has expired")
    return payload


def parse_cookies(cookie_header: str | None) -> Dict[str, str]:
    """Parse an HTTP Cookie header safely into key-value pairs."""
    out: Dict[str, str] = {}
    if not cookie_header:
        return out
    for part in cookie_header.split(";"):
        if "=" not in part:
            continue
        name, val = part.split("=", 1)
        clean_name = name.strip()
        if clean_name:
            out[clean_name] = val.strip().strip('"')
    return out


def sanitize_next_path(raw_next: Optional[str], default: str = "/#/approval") -> str:
    """Restrict post-login redirects to safe relative paths (blocks open redirects)."""
    if not raw_next:
        return default
    candidate = raw_next.strip()
    if (
        not candidate.startswith("/")
        or candidate.startswith("//")
        or "\\" in candidate
        or any(ord(ch) < 32 for ch in candidate)
    ):
        return default
    parsed = urlparse(candidate)
    if parsed.scheme or parsed.netloc:
        return default
    return candidate


def _validate_external_auth_url(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and parsed.netloc:
        return url
    if parsed.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"}:
        return url
    raise SSOAuthError("Auth endpoint must use HTTPS (except localhost development)", status_code=503)


def _http_json(
    method: str,
    url: str,
    *,
    json_body: Optional[Dict[str, Any]] = None,
    form_body: Optional[Dict[str, str]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 10.0,
) -> tuple[int, Any]:
    safe_url = _validate_external_auth_url(url)
    req_headers = {"Accept": "application/json", "User-Agent": "VulnFlow-SSO/1.0"}
    if headers:
        req_headers.update(headers)
    data: Optional[bytes] = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif form_body is not None:
        data = urlencode(form_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

    req = Request(url=safe_url, data=data, headers=req_headers, method=method)
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return int(resp.getcode() or 200), (json.loads(raw) if raw else {})
    except HTTPError as exc:
        raw_err = exc.read().decode("utf-8", errors="replace")[:500] if exc.fp else ""
        try:
            parsed = json.loads(raw_err) if raw_err else {}
        except json.JSONDecodeError:
            parsed = {"error_description": raw_err}
        return int(exc.code), parsed
    except (URLError, TimeoutError, OSError) as exc:
        raise SSOAuthError(f"Identity provider unreachable: {exc}", status_code=503) from exc


def generate_pkce_pair() -> tuple[str, str]:
    """Generate an RFC 7636 PKCE (code_verifier, S256 code_challenge) pair."""
    verifier = _b64url_encode(secrets.token_bytes(32))
    challenge = _b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def create_session_cookie_value(
    user: AuthenticatedUser,
    *,
    config: Optional[SSOConfig] = None,
) -> str:
    """Create an HMAC-signed session cookie payload for an authenticated approver."""
    cfg = config or SSOConfig.from_env()
    now = int(time.time())
    exp = user.expires_at if user.expires_at > now else (now + cfg.session_ttl_seconds)
    payload = {
        "v": 1,
        "sub": user.user_id,
        "email": user.email.strip().lower(),
        "email_verified": bool(user.email_verified),
        "name": user.name,
        "provider": user.provider,
        "groups": [str(g).strip().lower() for g in user.groups if str(g).strip()],
        "iat": now,
        "exp": exp,
    }
    return _sign_token(payload, cfg.session_secret)


def verify_session_cookie_value(
    raw_cookie: Optional[str],
    *,
    config: Optional[SSOConfig] = None,
) -> Optional[AuthenticatedUser]:
    """Verify session cookie integrity and expiry, returning AuthenticatedUser or None."""
    if not raw_cookie:
        return None
    cfg = config or SSOConfig.from_env()
    if not cfg.session_secret:
        return None
    try:
        payload = _verify_signed_token(raw_cookie, cfg.session_secret)
    except SSOAuthError:
        return None
    email = str(payload.get("email") or "").strip().lower()
    if not email:
        return None
    return AuthenticatedUser(
        user_id=str(payload.get("sub") or email),
        email=email,
        email_verified=bool(payload.get("email_verified", False)),
        provider=str(payload.get("provider") or "sso"),
        name=str(payload["name"]) if payload.get("name") else None,
        groups=[str(g).strip().lower() for g in (payload.get("groups") or []) if str(g).strip()],
        issued_at=int(payload.get("iat") or 0),
        expires_at=int(payload.get("exp") or 0),
    )


def format_set_cookie(
    name: str,
    value: str,
    *,
    max_age: int,
    base_url: str,
) -> str:
    """Build a hardened HttpOnly SameSite=Lax cookie header value."""
    parts = [
        f"{name}={value}",
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        f"Max-Age={max(0, int(max_age))}",
    ]
    if urlparse(base_url).scheme == "https":
        parts.append("Secure")
    return "; ".join(parts)


def _decode_jwt_unverified(id_token: str) -> Dict[str, Any]:
    """Decode OIDC ID token payload obtained directly from TLS token endpoint."""
    parts = id_token.split(".")
    if len(parts) != 3:
        raise SSOAuthError("Malformed OIDC id_token")
    try:
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        raise SSOAuthError("Corrupt OIDC id_token payload") from exc
    if not isinstance(payload, dict):
        raise SSOAuthError("Invalid OIDC id_token payload")
    return payload


def _extract_groups(claims: Dict[str, Any], claim_name: str = "groups") -> List[str]:
    raw = claims.get(claim_name)
    if raw is None and isinstance(claims.get("app_metadata"), dict):
        raw = claims["app_metadata"].get(claim_name)
    if raw is None and isinstance(claims.get("user_metadata"), dict):
        raw = claims["user_metadata"].get(claim_name)
    if isinstance(raw, list):
        return [str(item).strip().lower() for item in raw if str(item).strip()]
    if isinstance(raw, str):
        return [part.strip().lower() for part in raw.split(",") if part.strip()]
    return []


def _oidc_endpoints(cfg: SSOConfig) -> Dict[str, str]:
    if cfg.oidc_auth_url and cfg.oidc_token_url:
        return {
            "authorization_endpoint": cfg.oidc_auth_url,
            "token_endpoint": cfg.oidc_token_url,
            "userinfo_endpoint": cfg.oidc_userinfo_url,
            "issuer": cfg.oidc_issuer,
        }
    if not cfg.oidc_issuer:
        raise SSOAuthError("OIDC issuer or endpoints are not configured", status_code=503)

    now = time.time()
    cached = _DISCOVERY_CACHE.get(cfg.oidc_issuer)
    if cached and (now - cached[0]) < _DISCOVERY_TTL_SECONDS:
        doc = cached[1]
    else:
        disc_url = f"{cfg.oidc_issuer}/.well-known/openid-configuration"
        status, doc = _http_json("GET", disc_url)
        if status != 200 or not isinstance(doc, dict):
            raise SSOAuthError("Failed to fetch OIDC discovery metadata", status_code=503)
        _DISCOVERY_CACHE[cfg.oidc_issuer] = (now, doc)

    auth_ep = str(doc.get("authorization_endpoint") or cfg.oidc_auth_url or "")
    tok_ep = str(doc.get("token_endpoint") or cfg.oidc_token_url or "")
    info_ep = str(doc.get("userinfo_endpoint") or cfg.oidc_userinfo_url or "")
    if not auth_ep or not tok_ep:
        raise SSOAuthError("OIDC discovery response missing authorization/token endpoint", status_code=503)
    return {
        "authorization_endpoint": auth_ep,
        "token_endpoint": tok_ep,
        "userinfo_endpoint": info_ep,
        "issuer": str(doc.get("issuer") or cfg.oidc_issuer),
    }


def _verify_supabase_access_token(access_token: str, cfg: SSOConfig) -> AuthenticatedUser:
    if not cfg.supabase_url or not cfg.supabase_api_key:
        raise SSOAuthError("Supabase Auth is not configured", status_code=503)
    status, data = _http_json(
        "GET",
        f"{cfg.supabase_url}/auth/v1/user",
        headers={
            "apikey": cfg.supabase_api_key,
            "Authorization": f"Bearer {access_token}",
        },
    )
    if status != 200 or not isinstance(data, dict) or not data.get("email"):
        raise SSOAuthError("Invalid or expired Supabase session token", status_code=401)
    raw_app_meta = data.get("app_metadata")
    app_meta: Dict[str, Any] = raw_app_meta if isinstance(raw_app_meta, dict) else {}
    raw_user_meta = data.get("user_metadata")
    user_meta: Dict[str, Any] = raw_user_meta if isinstance(raw_user_meta, dict) else {}
    verified = bool(
        data.get("email_confirmed_at")
        or data.get("confirmed_at")
        or user_meta.get("email_verified")
    )
    prov_name = str(app_meta.get("provider") or "supabase")
    groups = _extract_groups(data, cfg.oidc_groups_claim)
    now = int(time.time())
    return AuthenticatedUser(
        user_id=str(data.get("id") or data["email"]),
        email=str(data["email"]).strip().lower(),
        email_verified=verified,
        provider=f"supabase:{prov_name}" if not prov_name.startswith("supabase:") else prov_name,
        name=str(user_meta.get("full_name") or user_meta.get("name") or "") or None,
        groups=groups,
        issued_at=now,
        expires_at=now + cfg.session_ttl_seconds,
    )


def verify_external_bearer_token(
    bearer_token: str,
    *,
    config: Optional[SSOConfig] = None,
) -> Optional[AuthenticatedUser]:
    """Validate a Supabase or OIDC Bearer access token directly with the configured IdP."""
    cfg = config or SSOConfig.from_env()
    token = bearer_token.strip()
    if not token:
        return None
    if cfg.backend == "supabase":
        try:
            return _verify_supabase_access_token(token, cfg)
        except SSOAuthError:
            return None
    if cfg.backend == "oidc":
        try:
            endpoints = _oidc_endpoints(cfg)
            userinfo_url = endpoints.get("userinfo_endpoint")
            if not userinfo_url:
                return None
            status, data = _http_json(
                "GET",
                userinfo_url,
                headers={"Authorization": f"Bearer {token}"},
            )
            if status != 200 or not isinstance(data, dict) or not data.get("email"):
                return None
            now = int(time.time())
            return AuthenticatedUser(
                user_id=str(data.get("sub") or data["email"]),
                email=str(data["email"]).strip().lower(),
                email_verified=bool(data.get("email_verified", False)),
                provider="oidc",
                name=str(data.get("name") or "") or None,
                groups=_extract_groups(data, cfg.oidc_groups_claim),
                issued_at=now,
                expires_at=now + cfg.session_ttl_seconds,
            )
        except SSOAuthError:
            return None
    return None


def resolve_authenticated_user(
    headers: Dict[str, str],
    *,
    config: Optional[SSOConfig] = None,
) -> Optional[AuthenticatedUser]:
    """Extract and verify user identity from session cookie or Authorization Bearer JWT."""
    cfg = config or SSOConfig.from_env()
    lower_headers = {k.lower(): v for k, v in headers.items()}
    cookies = parse_cookies(lower_headers.get("cookie"))
    session_user = verify_session_cookie_value(cookies.get(SESSION_COOKIE_NAME), config=cfg)
    if session_user is not None:
        return session_user

    auth_hdr = lower_headers.get("authorization", "")
    if auth_hdr.startswith("Bearer "):
        token = auth_hdr[len("Bearer ") :].strip()
        # Only verify JWT/IdP tokens here; static M2M VULNFLOW_API_TOKEN is handled separately.
        if token and token != os.getenv("VULNFLOW_API_TOKEN", "").strip():
            return verify_external_bearer_token(token, config=cfg)
    return None


def build_login_redirect(
    *,
    next_path: Optional[str] = None,
    provider_override: Optional[str] = None,
    callback_base_url: Optional[str] = None,
    config: Optional[SSOConfig] = None,
) -> tuple[str, str]:
    """Start Authorization Code + PKCE flow for Supabase Auth or generic OIDC."""
    cfg = config or SSOConfig.from_env()
    if cfg.backend not in {"supabase", "oidc"}:
        raise SSOAuthError("No SSO/OIDC identity provider is configured", status_code=503)

    safe_next = sanitize_next_path(next_path)
    base_url = (callback_base_url or cfg.public_base_url).rstrip("/")
    callback_url = f"{base_url}/api/auth/callback"
    state_val = _b64url_encode(secrets.token_bytes(24))
    nonce_val = _b64url_encode(secrets.token_bytes(24))
    verifier, challenge = generate_pkce_pair()

    if cfg.backend == "supabase":
        chosen = (provider_override or cfg.supabase_login_method or "google").strip().lower()
        if chosen == "otp":
            raise SSOAuthError("Email OTP login uses /api/auth/otp/send rather than OAuth redirect", status_code=400)
        if chosen == "sso":
            if not cfg.supabase_sso_domain and not cfg.supabase_sso_provider_id:
                raise SSOAuthError(
                    "VULNFLOW_AUTH_SSO_DOMAIN or VULNFLOW_AUTH_SSO_PROVIDER_ID is required for SAML SSO",
                    status_code=503,
                )
            sso_body: Dict[str, Any] = {
                "redirect_to": f"{callback_url}?{urlencode({'state': state_val})}",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
            if cfg.supabase_sso_provider_id:
                sso_body["provider_id"] = cfg.supabase_sso_provider_id
            else:
                sso_body["domain"] = cfg.supabase_sso_domain
            status, res = _http_json(
                "POST",
                f"{cfg.supabase_url}/auth/v1/sso",
                json_body=sso_body,
                headers={"apikey": cfg.supabase_api_key},
            )
            auth_url = str(res.get("url") or "") if isinstance(res, dict) else ""
            if status != 200 or not auth_url:
                raise SSOAuthError("Supabase Enterprise SSO failed to return redirect URL", status_code=502)
        else:
            params = {
                "provider": chosen,
                "redirect_to": f"{callback_url}?{urlencode({'state': state_val})}",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
            auth_url = f"{cfg.supabase_url}/auth/v1/authorize?{urlencode(params)}"
    else:
        chosen = "oidc"
        endpoints = _oidc_endpoints(cfg)
        params = {
            "response_type": "code",
            "client_id": cfg.oidc_client_id,
            "redirect_uri": callback_url,
            "scope": cfg.oidc_scopes,
            "state": state_val,
            "nonce": nonce_val,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        auth_url = f"{endpoints['authorization_endpoint']}?{urlencode(params)}"

    pkce_cookie = _sign_token(
        {
            "state": state_val,
            "nonce": nonce_val,
            "verifier": verifier,
            "next": safe_next,
            "provider": chosen,
            "backend": cfg.backend,
            "exp": int(time.time()) + 600,
        },
        cfg.session_secret,
    )
    return _validate_external_auth_url(auth_url), pkce_cookie


def complete_oauth_callback(
    *,
    code: str,
    state: str,
    pkce_cookie: Optional[str],
    callback_base_url: Optional[str] = None,
    config: Optional[SSOConfig] = None,
) -> tuple[AuthenticatedUser, str]:
    """Verify state/PKCE, exchange authorization code, and return AuthenticatedUser + redirect path."""
    cfg = config or SSOConfig.from_env()
    if not code or not state or not pkce_cookie:
        raise SSOAuthError("Missing OAuth callback parameters", status_code=400)

    tx = _verify_signed_token(pkce_cookie, cfg.session_secret)
    if not hmac.compare_digest(str(tx.get("state") or ""), state):
        raise SSOAuthError("Invalid OAuth state parameter", status_code=401)

    verifier = str(tx.get("verifier") or "")
    next_path = sanitize_next_path(str(tx.get("next") or "/#/approval"))
    backend = str(tx.get("backend") or cfg.backend)
    base_url = (callback_base_url or cfg.public_base_url).rstrip("/")
    callback_url = f"{base_url}/api/auth/callback"

    if backend == "supabase":
        status, tok_data = _http_json(
            "POST",
            f"{cfg.supabase_url}/auth/v1/token?grant_type=pkce",
            json_body={"auth_code": code, "code_verifier": verifier},
            headers={"apikey": cfg.supabase_api_key},
        )
        access_token = str(tok_data.get("access_token") or "") if isinstance(tok_data, dict) else ""
        if status != 200 or not access_token:
            raise SSOAuthError("Supabase PKCE token exchange failed", status_code=401)
        return _verify_supabase_access_token(access_token, cfg), next_path

    if backend == "oidc":
        endpoints = _oidc_endpoints(cfg)
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": callback_url,
            "client_id": cfg.oidc_client_id,
            "code_verifier": verifier,
        }
        if cfg.oidc_client_secret:
            form["client_secret"] = cfg.oidc_client_secret
        status, tok_data = _http_json("POST", endpoints["token_endpoint"], form_body=form)
        if status != 200 or not isinstance(tok_data, dict):
            raise SSOAuthError("OIDC authorization code exchange failed", status_code=401)

        id_claims: Dict[str, Any] = {}
        if tok_data.get("id_token"):
            id_claims = _decode_jwt_unverified(str(tok_data["id_token"]))
            expected_nonce = str(tx.get("nonce") or "")
            if expected_nonce and not hmac.compare_digest(str(id_claims.get("nonce") or ""), expected_nonce):
                raise SSOAuthError("OIDC id_token nonce mismatch", status_code=401)
            if int(id_claims.get("exp") or 0) <= int(time.time()):
                raise SSOAuthError("OIDC id_token has expired", status_code=401)
            aud = id_claims.get("aud")
            aud_ok = (aud == cfg.oidc_client_id) or (isinstance(aud, list) and cfg.oidc_client_id in aud)
            if not aud_ok:
                raise SSOAuthError("OIDC id_token audience mismatch", status_code=401)
            expected_iss = endpoints.get("issuer") or cfg.oidc_issuer
            if expected_iss and str(id_claims.get("iss") or "").rstrip("/") != expected_iss.rstrip("/"):
                raise SSOAuthError("OIDC id_token issuer mismatch", status_code=401)

        userinfo: Dict[str, Any] = {}
        access_token = str(tok_data.get("access_token") or "")
        if access_token and endpoints.get("userinfo_endpoint"):
            ui_status, ui_data = _http_json(
                "GET",
                endpoints["userinfo_endpoint"],
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if ui_status == 200 and isinstance(ui_data, dict):
                userinfo = ui_data

        merged = {**id_claims, **userinfo}
        email = str(merged.get("email") or "").strip().lower()
        if not email:
            raise SSOAuthError("OIDC provider did not return an email address", status_code=401)
        now = int(time.time())
        user = AuthenticatedUser(
            user_id=str(merged.get("sub") or email),
            email=email,
            email_verified=bool(merged.get("email_verified", False)),
            provider="oidc",
            name=str(merged.get("name") or "") or None,
            groups=_extract_groups(merged, cfg.oidc_groups_claim),
            issued_at=now,
            expires_at=now + cfg.session_ttl_seconds,
        )
        return user, next_path

    raise SSOAuthError("Unsupported SSO callback backend", status_code=400)


def send_supabase_email_otp(
    email: str,
    *,
    config: Optional[SSOConfig] = None,
) -> Dict[str, Any]:
    """Request a 6-digit OTP email from Supabase Auth without auto-creating unknown users."""
    cfg = config or SSOConfig.from_env()
    if cfg.backend != "supabase" or not cfg.supabase_url or not cfg.supabase_api_key:
        raise SSOAuthError("Supabase Auth is not configured", status_code=503)
    clean_email = email.strip().lower()
    if "@" not in clean_email:
        raise SSOAuthError("A valid email address is required", status_code=422)
    status, data = _http_json(
        "POST",
        f"{cfg.supabase_url}/auth/v1/otp",
        json_body={"email": clean_email, "create_user": False},
        headers={"apikey": cfg.supabase_api_key},
    )
    if status not in (200, 204):
        detail = (
            data.get("msg") or data.get("error_description") or data.get("message")
            if isinstance(data, dict)
            else ""
        )
        raise SSOAuthError(detail or "Could not dispatch Supabase OTP email", status_code=400)
    return {"status": "sent", "email": clean_email}


def verify_supabase_email_otp(
    email: str,
    otp_code: str,
    *,
    config: Optional[SSOConfig] = None,
) -> AuthenticatedUser:
    """Verify a Supabase Auth email OTP code and validate the issued session."""
    cfg = config or SSOConfig.from_env()
    if cfg.backend != "supabase" or not cfg.supabase_url or not cfg.supabase_api_key:
        raise SSOAuthError("Supabase Auth is not configured", status_code=503)
    clean_email = email.strip().lower()
    clean_code = otp_code.strip()
    if "@" not in clean_email or not clean_code:
        raise SSOAuthError("Email and verification code are required", status_code=422)
    status, data = _http_json(
        "POST",
        f"{cfg.supabase_url}/auth/v1/verify",
        json_body={"email": clean_email, "token": clean_code, "type": "email"},
        headers={"apikey": cfg.supabase_api_key},
    )
    access_token = str(data.get("access_token") or "") if isinstance(data, dict) else ""
    if status != 200 or not access_token:
        raise SSOAuthError("Invalid or expired verification code", status_code=401)
    user = _verify_supabase_access_token(access_token, cfg)
    return AuthenticatedUser(
        user_id=user.user_id,
        email=user.email,
        email_verified=True,
        provider="supabase:otp",
        name=user.name,
        groups=user.groups,
        issued_at=user.issued_at,
        expires_at=user.expires_at,
    )


def authorize_approver(
    user: AuthenticatedUser,
    *,
    required_group: str = "security",
    expected_reviewer: Optional[str] = None,
    db_check: Optional[Callable[[str, str], Optional[bool]]] = None,
    config: Optional[SSOConfig] = None,
) -> tuple[bool, str]:
    """
    Verify that an authenticated user is authorized to approve for the requested group.

    Returns (allowed, reason).
    `db_check(email, group)` returns True/False when DB approver rules exist, or None if unconfigured.
    """
    cfg = config or SSOConfig.from_env()
    if cfg.require_verified_email and not user.email_verified:
        return False, "Authenticated email address is not verified by the identity provider"

    email = user.email.strip().lower()
    group = (required_group or "security").strip().lower()

    if cfg.allowed_domains:
        domain = email.split("@", 1)[1] if "@" in email else ""
        if domain not in cfg.allowed_domains:
            return False, f"Email domain '{domain}' is not in VULNFLOW_ALLOWED_APPROVER_DOMAINS"

    if expected_reviewer and "@" in expected_reviewer:
        if email != expected_reviewer.strip().lower():
            return False, f"This approval link was issued for {expected_reviewer}, not {email}"

    if db_check is not None:
        db_result = db_check(email, group)
        if db_result is True:
            return True, "Authorized by database approver directory"
        if db_result is False:
            return False, f"{email} is not an active approver for group '{group}'"

    if group in user.groups:
        return True, f"Authorized by IdP group claim '{group}'"

    group_emails = cfg.group_allowlist.get(group)
    if group_emails:
        if email in group_emails:
            return True, f"Authorized for group '{group}'"
        return False, f"{email} is not an authorized approver for group '{group}'"

    if cfg.global_allowlist:
        if email in cfg.global_allowlist:
            return True, "Authorized by global approver allowlist"
        return False, f"{email} is not in the configured approver allowlist"

    if expected_reviewer and "@" in expected_reviewer:
        return True, "Matches signed reviewer identity"

    return False, f"No approver allowlist or IdP group membership matched '{email}' for '{group}'"
