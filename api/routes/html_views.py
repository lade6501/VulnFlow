"""
api/routes/html_views.py
Loads and renders HTML templates for approval links and SSO authentication flows.
"""

from __future__ import annotations

import html
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
_HEADER_COMMENT_RE = re.compile(r"^\s*<!--[\s\S]*?-->\s*")


@lru_cache(maxsize=16)
def _load_template(name: str) -> str:
    raw = (_TEMPLATES_DIR / name).read_text(encoding="utf-8")
    return _HEADER_COMMENT_RE.sub("", raw, count=1)


def _render_template(name: str, replacements: Dict[str, str]) -> str:
    rendered = _load_template(name)
    for key, value in replacements.items():
        rendered = rendered.replace(f"{{{{{key}}}}}", value)
    return rendered


def render_action_page(
    title: str,
    body_html: str,
    *,
    eyebrow: str = "VulnFlow Control Plane",
    max_width: str = "640px",
) -> str:
    """Wrap body HTML inside the shared control-plane card layout."""
    return _render_template(
        "action_layout.html",
        {
            "TITLE": html.escape(title),
            "EYEBROW": html.escape(eyebrow),
            "MAX_WIDTH": max_width,
            "CONTENT": body_html,
        },
    )


def render_status_paragraph(message: str, *, tone: str = "muted") -> str:
    """Render an escaped status/error paragraph."""
    cls = {
        "error": "msg-error",
        "success": "msg-success",
        "warn": "msg-warn",
        "muted": "msg-muted",
    }.get(tone, "msg-muted")
    return f"<p class='{cls}'>{html.escape(message)}</p>"


def render_sso_otp_gate_page(next_path: str) -> str:
    """Render the unauthenticated Supabase Email OTP gate page."""
    form_html = _render_template(
        "sso_otp_send.html",
        {"NEXT_PATH": html.escape(next_path, quote=True)},
    )
    content = _render_template(
        "sso_login_gate.html",
        {
            "PROMPT_TEXT": (
                "Sign in with your authorized corporate email to verify your identity "
                "before reviewing or approving this request."
            ),
            "ACTION_CONTROL": form_html,
        },
    )
    return render_action_page("Sign In Required (Supabase Auth)", content)


def render_sso_redirect_gate_page(login_href: str, provider_label: str) -> str:
    """Render the unauthenticated OAuth/OIDC/SAML redirect gate page."""
    button = (
        f"<a href='{html.escape(login_href, quote=True)}' class='btn btn-dark'>"
        f"{html.escape(provider_label)}</a>"
    )
    content = _render_template(
        "sso_login_gate.html",
        {
            "PROMPT_TEXT": (
                "SSO verification is required before viewing remediation details "
                "or submitting an approval."
            ),
            "ACTION_CONTROL": button,
        },
    )
    return render_action_page("SSO Sign-In Required", content)


def render_otp_verify_page(
    *,
    email: str,
    next_path: str,
    notice: str = "",
    error: str = "",
) -> bytes:
    """Render the 6-digit OTP verification form page as UTF-8 bytes."""
    notice_html = f"<p class='alert-ok'>{html.escape(notice)}</p>" if notice else ""
    error_html = f"<p class='alert-err'>{html.escape(error)}</p>" if error else ""
    content = _render_template(
        "sso_otp_verify.html",
        {
            "NOTICE_HTML": notice_html,
            "ERROR_HTML": error_html,
            "NEXT_PATH": html.escape(next_path, quote=True),
            "EMAIL": html.escape(email, quote=True),
        },
    )
    return render_action_page(
        "Verify Email Code",
        content,
        eyebrow="VulnFlow Identity Verification",
        max_width="520px",
    ).encode("utf-8")


def render_approval_confirmation_page(
    *,
    token: str,
    action: str,
    run_id: str,
    reviewer: str,
    reviewer_group: str,
    auth_provider: Optional[str],
    plan_rows_data: List[Dict[str, str]],
) -> str:
    """Render the authenticated GET confirmation page for email approval actions."""
    rows: List[str] = []
    for item in plan_rows_data:
        pid = item["id"]
        pkg = html.escape(item["package"])
        ver = html.escape(item["version"])
        tier = html.escape(item["risk_tier"])
        desc = f" &rarr; <code>{ver}</code> ({tier})" if ver else ""
        checkbox = (
            f"<input type='checkbox' name='plan_id' value='{html.escape(pid, quote=True)}' checked style='margin-right:8px;'>"
            if action == "review"
            else f"<input type='hidden' name='plan_id' value='{html.escape(pid, quote=True)}'>"
        )
        rows.append(
            "<li class='plan-item'>"
            f"<label class='plan-label'>{checkbox}"
            f"<span><strong>{pkg}</strong>{desc} "
            f"<span class='plan-id'>[{html.escape(pid)}]</span>"
            "</span></label></li>"
        )

    plan_count = len(plan_rows_data)
    if action == "review":
        buttons_html = (
            "<button type='submit' name='decision' value='approve' class='btn btn-approve'>Approve Selected</button>"
            "<button type='submit' name='decision' value='reject' class='btn btn-reject'>Reject Selected</button>"
        )
        heading = f"Review & Select Plans ({plan_count})"
    elif action == "approve":
        buttons_html = (
            "<input type='hidden' name='decision' value='approve'>"
            f"<button type='submit' class='btn btn-approve'>Confirm Approve ({plan_count})</button>"
        )
        heading = f"Confirm Approval ({plan_count} plan(s))"
    else:
        buttons_html = (
            "<input type='hidden' name='decision' value='reject'>"
            f"<button type='submit' class='btn btn-reject'>Confirm Reject ({plan_count})</button>"
        )
        heading = f"Confirm Rejection ({plan_count} plan(s))"

    verified_badge = (
        f" &bull; Auth: <code>{html.escape(auth_provider)}</code>"
        if auth_provider
        else ""
    )
    content = _render_template(
        "approval_confirm.html",
        {
            "RUN_ID": html.escape(run_id),
            "REVIEWER": html.escape(reviewer),
            "REVIEWER_GROUP": html.escape(reviewer_group),
            "VERIFIED_BADGE": verified_badge,
            "TOKEN": html.escape(token, quote=True),
            "PLAN_ROWS": "".join(rows),
            "BUTTONS_HTML": buttons_html,
        },
    )
    return render_action_page(heading, content)


def render_approval_result_page(
    *,
    verb: str,
    count: int,
    reviewer: str,
    reviewer_group: str,
    batch_res: Dict[str, Any],
) -> str:
    """Render the post-submit confirmation page for an email approval decision."""
    resume_mode = batch_res.get("resume_mode")
    if resume_mode == "github_workflow_dispatch":
        status_line = (
            "<p class='meta'>GitHub Actions resume workflow triggered "
            f"(<code>{html.escape(str(batch_res.get('terminal_status')))}</code>).</p>"
        )
    elif resume_mode in ("github_workflow_dispatch_unconfigured", "github_workflow_dispatch_failed"):
        dispatch_info = batch_res.get("workflow_dispatch") or {}
        detail = (
            dispatch_info.get("reason")
            or dispatch_info.get("error")
            or batch_res.get("terminal_status")
            or "unknown"
        )
        status_line = (
            "<p class='msg-warn'>Approval recorded, but GitHub Actions "
            "resume workflow did <strong>not</strong> start "
            f"(<code>{html.escape(str(detail))}</code>). Check <code>GITHUB_TOKEN</code> and "
            "<code>VULNFLOW_GITHUB_RESUME_WORKFLOW</code> on the server.</p>"
        )
    elif resume_mode == "deferred_to_ci":
        status_line = (
            "<p class='meta'>Approval recorded for remote CI repository; "
            "remediation will resume on the next GitHub Actions run.</p>"
        )
    elif batch_res.get("terminal_status"):
        status_line = (
            f"<p class='meta'>Workflow status: "
            f"<strong>{html.escape(str(batch_res.get('terminal_status')))}</strong> "
            f"(PRs opened: {batch_res.get('prs_opened', 0)})</p>"
        )
    else:
        status_line = ""

    body = (
        f"<p class='msg-success'>Recorded <strong>{html.escape(verb.lower())}</strong> decision for "
        f"<strong>{count}</strong> plan(s) by <code>{html.escape(reviewer)}</code> "
        f"({html.escape(reviewer_group)}).</p>{status_line}"
    )
    return render_action_page(f"{verb} {count} Plan(s)", body)
