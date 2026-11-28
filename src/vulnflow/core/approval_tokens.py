"""
src/vulnflow/core/approval_tokens.py
HMAC-SHA256 signed tokens for Gmail-safe human approval actions.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

_REMOTE_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def is_remote_repo_slug(value: Optional[str]) -> bool:
    """Return True if value looks like an owner/repo slug rather than a local path."""
    if not value:
        return False
    clean = value.strip()
    if clean in (".", "..") or clean.startswith(("/", "\\")) or ".." in clean.split("/"):
        return False
    return bool(_REMOTE_SLUG_RE.match(clean)) and not Path(clean).exists()


class ApprovalTokenError(ValueError):
    """Raised when an email approval token is missing, malformed, expired, or tampered."""


_CONSUMED_LOCK = threading.Lock()
_CONSUMED_JTIS: Dict[str, float] = {}


def get_approval_signing_secret() -> str:
    """Resolve the HMAC signing secret for email approval tokens."""
    return (
        os.getenv("VULNFLOW_APPROVAL_SIGNING_SECRET", "").strip()
        or os.getenv("VULNFLOW_WEBHOOK_SECRET", "").strip()
    )


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padding = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode((raw + padding).encode("ascii"))


def create_email_action_token(
    *,
    plan_ids: List[str],
    action: str,
    run_id: str,
    repo_path: str,
    reviewer: str,
    reviewer_group: str = "security",
    git_ref: Optional[str] = None,
    secret: Optional[str] = None,
    ttl_seconds: int = 259200,
) -> str:
    """Create a URL-safe HMAC-SHA256 signed token authorizing a confirmation view."""
    signing_secret = (secret if secret is not None else get_approval_signing_secret()).strip()
    if not signing_secret:
        raise ApprovalTokenError("Approval signing secret is not configured")
    clean_action = action.lower().strip()
    if clean_action not in {"approve", "reject", "review"}:
        raise ApprovalTokenError(f"Unsupported email action '{action}'")
    clean_plans = [str(pid).strip() for pid in plan_ids if str(pid).strip()]
    if not clean_plans:
        raise ApprovalTokenError("At least one plan_id is required")

    now = int(time.time())
    payload: Dict[str, Any] = {
        "v": 1,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + max(60, int(ttl_seconds)),
        "action": clean_action,
        "plan_ids": clean_plans,
        "run_id": str(run_id),
        "repo_path": str(repo_path),
        "reviewer": str(reviewer),
        "reviewer_group": str(reviewer_group or "security"),
    }
    clean_ref = (git_ref or "").strip()
    if clean_ref and ".." not in clean_ref and not any(ch.isspace() for ch in clean_ref):
        payload["git_ref"] = clean_ref
    body_b64 = _b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(signing_secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{body_b64}.{_b64url_encode(sig)}"


def verify_email_action_token(token: str, *, secret: Optional[str] = None) -> Dict[str, Any]:
    """Verify signature, expiration, and required claims on an email action token."""
    signing_secret = (secret if secret is not None else get_approval_signing_secret()).strip()
    if not signing_secret:
        raise ApprovalTokenError("Approval signing secret is not configured")
    if not token or "." not in token:
        raise ApprovalTokenError("Malformed approval token")

    parts = token.split(".", 1)
    if len(parts) != 2:
        raise ApprovalTokenError("Malformed approval token")
    body_b64, sig_b64 = parts
    expected_sig = hmac.new(
        signing_secret.encode("utf-8"),
        body_b64.encode("ascii"),
        hashlib.sha256,
    ).digest()

    try:
        supplied_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise ApprovalTokenError("Malformed approval token signature") from exc

    if not hmac.compare_digest(supplied_sig, expected_sig):
        raise ApprovalTokenError("Invalid approval token signature")

    try:
        payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
    except Exception as exc:
        raise ApprovalTokenError("Corrupt approval token payload") from exc

    if not isinstance(payload, dict):
        raise ApprovalTokenError("Invalid approval token payload")

    exp = int(payload.get("exp", 0))
    if exp <= int(time.time()):
        raise ApprovalTokenError("Approval token has expired")

    action = str(payload.get("action", "")).lower()
    plan_ids = payload.get("plan_ids")
    if action not in {"approve", "reject", "review"} or not isinstance(plan_ids, list) or not plan_ids:
        raise ApprovalTokenError("Incomplete approval token claims")

    return payload


def _consumed_store_path(repo_path: Optional[str] = None) -> Path:
    if not repo_path or repo_path in (".", "workspace") or is_remote_repo_slug(repo_path):
        return Path(".vulnflow") / "consumed_email_tokens.json"
    return Path(repo_path) / ".vulnflow" / "consumed_email_tokens.json"


def is_token_consumed(jti: str, repo_path: Optional[str] = None) -> bool:
    """Return True if a token jti has already been executed via POST."""
    if not jti:
        return False
    with _CONSUMED_LOCK:
        if jti in _CONSUMED_JTIS:
            return True
        path = _consumed_store_path(repo_path)
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and jti in data:
                    _CONSUMED_JTIS[jti] = float(data[jti])
                    return True
            except Exception:
                return False
    return False


def mark_token_consumed(jti: str, exp: int, repo_path: Optional[str] = None) -> None:
    """Record a token jti as consumed to prevent duplicate POST replay."""
    if not jti:
        return
    now = time.time()
    with _CONSUMED_LOCK:
        _CONSUMED_JTIS[jti] = float(exp)
        path = _consumed_store_path(repo_path)
        try:
            existing: Dict[str, float] = {}
            if path.exists():
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = {k: float(v) for k, v in loaded.items() if float(v) > now}
            existing[jti] = float(exp)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
        except Exception:
            pass
