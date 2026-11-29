"""
src/vulnflow/notifications/email_template.py
Gmail-compatible HTML and plain-text templates for consolidated batch approval digests.
"""

from __future__ import annotations

import html
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from vulnflow.core.approval_tokens import create_email_action_token
from vulnflow.core.redaction import redact_secrets

# Keep emails compact to stay well below Gmail's ~102 KB message-clipping threshold
MAX_INLINE_PLANS = 12
MAX_PER_ROW_BUTTON_PLANS = 10


def _esc(value: Any, max_len: int = 240) -> str:
    text = redact_secrets(str(value or ""))
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return html.escape(text, quote=True)


def _plan_id(plan: Dict[str, Any], idx: int) -> str:
    return str(plan.get("id") or plan.get("plan_id") or f"PLAN-{idx + 1}")


def _is_secret_plan(plan: Dict[str, Any]) -> bool:
    action = str(plan.get("action", "")).lower()
    pkg = str(plan.get("target_package") or plan.get("root_cause_id") or "").lower()
    return action == "rotate" or "secret:" in pkg


def _action_url(base_url: str, token: str) -> str:
    return f"{base_url.rstrip('/')}/api/approvals/email-action?token={quote(token, safe='')}"


def render_approval_digest_html(
    *,
    run_id: str,
    repo: str,
    approved_plans: List[Dict[str, Any]],
    pending_plans: List[Dict[str, Any]],
    reviewer: str,
    reviewer_group: str = "security",
    git_ref: Optional[str] = None,
    ui_base_url: str = "http://localhost:8000",
    signing_secret: Optional[str] = None,
    previously_approved_plans: Optional[List[Dict[str, Any]]] = None,
) -> str:
    """
    Render a responsive, inline-styled HTML approval digest email.

    - Small runs (<= 10 pending): includes per-row Approve/Reject links plus batch actions.
    - Large runs (> 10 pending, e.g. 39 plans): omits per-row buttons and caps inline rows
      to prevent Gmail clipping, directing reviewers to a 1-click batch-selection checklist.
    """
    safe_run_id = _esc(run_id, 64)
    safe_repo = _esc(repo, 120)
    safe_group = _esc(reviewer_group, 64)
    base_url = (ui_base_url or "http://localhost:8000").rstrip("/")

    pending_ids = [_plan_id(p, i) for i, p in enumerate(pending_plans)]
    non_secret_ids = [_plan_id(p, i) for i, p in enumerate(pending_plans) if not _is_secret_plan(p)]
    secret_count = len(pending_ids) - len(non_secret_ids)

    review_url = f"{base_url}/approvals"
    approve_all_url = ""
    reject_all_url = ""

    if signing_secret and pending_ids:
        review_token = create_email_action_token(
            plan_ids=pending_ids,
            action="review",
            run_id=run_id,
            repo_path=repo,
            reviewer=reviewer,
            reviewer_group=reviewer_group,
            git_ref=git_ref,
            secret=signing_secret,
        )
        review_url = _action_url(base_url, review_token)

        if non_secret_ids:
            approve_token = create_email_action_token(
                plan_ids=non_secret_ids,
                action="approve",
                run_id=run_id,
                repo_path=repo,
                reviewer=reviewer,
                reviewer_group=reviewer_group,
                git_ref=git_ref,
                secret=signing_secret,
            )
            approve_all_url = _action_url(base_url, approve_token)

        reject_token = create_email_action_token(
            plan_ids=pending_ids,
            action="reject",
            run_id=run_id,
            repo_path=repo,
            reviewer=reviewer,
            reviewer_group=reviewer_group,
            git_ref=git_ref,
            secret=signing_secret,
        )
        reject_all_url = _action_url(base_url, reject_token)

    # Sort secrets and critical/major items to top so highest-risk items always show inline
    sorted_pending = sorted(
        enumerate(pending_plans),
        key=lambda item: (0 if _is_secret_plan(item[1]) else 1, item[0]),
    )
    visible_pending = sorted_pending[:MAX_INLINE_PLANS]
    hidden_count = max(0, len(pending_plans) - len(visible_pending))
    show_row_buttons = bool(signing_secret) and 0 < len(pending_plans) <= MAX_PER_ROW_BUTTON_PLANS

    cta_buttons: List[str] = []
    if pending_plans:
        cta_buttons.append(
            f'<a href="{html.escape(review_url, quote=True)}" '
            'style="display:inline-block;padding:11px 18px;margin:0 8px 8px 0;'
            'background:#0f172a;color:#ffffff;text-decoration:none;border-radius:6px;'
            'font-size:13px;font-weight:700;">'
            f'Review &amp; Select Batch ({len(pending_plans)})</a>'
        )
    if approve_all_url:
        label = (
            f"Approve All Dependency Plans ({len(non_secret_ids)})"
            if secret_count > 0
            else f"Approve All ({len(non_secret_ids)})"
        )
        cta_buttons.append(
            f'<a href="{html.escape(approve_all_url, quote=True)}" '
            'style="display:inline-block;padding:11px 18px;margin:0 8px 8px 0;'
            'background:#059669;color:#ffffff;text-decoration:none;border-radius:6px;'
            'font-size:13px;font-weight:700;">'
            f"{label}</a>"
        )
    if reject_all_url:
        cta_buttons.append(
            f'<a href="{html.escape(reject_all_url, quote=True)}" '
            'style="display:inline-block;padding:11px 18px;margin:0 0 8px 0;'
            'background:#dc2626;color:#ffffff;text-decoration:none;border-radius:6px;'
            'font-size:13px;font-weight:700;">'
            f"Reject All ({len(pending_ids)})</a>"
        )

    rows_html: List[str] = []
    for orig_idx, plan in visible_pending:
        pid = _plan_id(plan, orig_idx)
        pkg = _esc(plan.get("target_package") or plan.get("root_cause_id") or "package", 90)
        ver = _esc(plan.get("target_version") or "N/A", 40)
        action_val = _esc(str(plan.get("action", "bump")).upper(), 20)
        tier_val = _esc(str(plan.get("risk_tier", "review")).upper(), 20)
        policy_reason = ""
        pol = plan.get("policy_result")
        if isinstance(pol, dict):
            policy_reason = str(pol.get("reason", ""))
        reason = _esc(policy_reason or plan.get("rationale") or "Requires human security review.", 140)

        badge_bg = "#fee2e2" if _is_secret_plan(plan) else "#fef3c7"
        badge_fg = "#991b1b" if _is_secret_plan(plan) else "#92400e"

        action_cell = ""
        if show_row_buttons and signing_secret:
            p_app = create_email_action_token(
                plan_ids=[pid],
                action="approve",
                run_id=run_id,
                repo_path=repo,
                reviewer=reviewer,
                reviewer_group=reviewer_group,
                git_ref=git_ref,
                secret=signing_secret,
            )
            p_rej = create_email_action_token(
                plan_ids=[pid],
                action="reject",
                run_id=run_id,
                repo_path=repo,
                reviewer=reviewer,
                reviewer_group=reviewer_group,
                git_ref=git_ref,
                secret=signing_secret,
            )
            action_cell = (
                '<td style="padding:10px 8px;border-bottom:1px solid #e2e8f0;white-space:nowrap;text-align:right;">'
                f'<a href="{html.escape(_action_url(base_url, p_app), quote=True)}" '
                'style="display:inline-block;padding:6px 10px;margin-right:4px;background:#059669;'
                'color:#ffffff;text-decoration:none;border-radius:4px;font-size:12px;font-weight:700;">Approve</a>'
                f'<a href="{html.escape(_action_url(base_url, p_rej), quote=True)}" '
                'style="display:inline-block;padding:6px 10px;background:#dc2626;'
                'color:#ffffff;text-decoration:none;border-radius:4px;font-size:12px;font-weight:700;">Reject</a>'
                "</td>"
            )

        rows_html.append(
            "<tr>"
            '<td style="padding:10px 8px;border-bottom:1px solid #e2e8f0;">'
            f'<div style="font-weight:700;color:#0f172a;font-size:13px;">{pkg}</div>'
            f'<div style="color:#64748b;font-size:11px;font-family:monospace;">{_esc(pid, 48)}</div>'
            "</td>"
            '<td style="padding:10px 8px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#334155;">'
            f'<strong>{action_val}</strong> &rarr; <code>{ver}</code>'
            "</td>"
            '<td style="padding:10px 8px;border-bottom:1px solid #e2e8f0;">'
            f'<span style="display:inline-block;padding:2px 7px;border-radius:999px;font-size:11px;'
            f'font-weight:700;background:{badge_bg};color:{badge_fg};">{tier_val}</span>'
            f'<div style="color:#475569;font-size:11px;margin-top:4px;">{reason}</div>'
            "</td>"
            f"{action_cell}"
            "</tr>"
        )

    overflow_banner = ""
    if hidden_count > 0:
        overflow_banner = (
            f'<div style="padding:12px 14px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:6px;'
            'margin-top:12px;font-size:13px;color:#334155;">'
            f'Showing top {len(visible_pending)} of <strong>{len(pending_plans)}</strong> pending plans to keep '
            'this digest concise. '
            f'<a href="{html.escape(review_url, quote=True)}" style="color:#0284c7;font-weight:700;">'
            f"Open all {len(pending_plans)} plans in the batch checklist &rarr;</a>"
            "</div>"
        )

    secret_notice = ""
    if secret_count > 0 and approve_all_url:
        secret_notice = (
            '<div style="padding:10px 14px;background:#fef2f2;border:1px solid #fecaca;border-radius:6px;'
            'margin-top:12px;font-size:12px;color:#991b1b;">'
            f"<strong>Security Safeguard:</strong> {secret_count} secret-rotation plan(s) are excluded from "
            '"Approve All" and require explicit selection in the batch checklist.'
            "</div>"
        )

    prev_approved = list(previously_approved_plans or [])

    auto_section = ""
    if approved_plans:
        auto_names = ", ".join(
            _esc(p.get("target_package") or p.get("root_cause_id") or "package", 40)
            for p in approved_plans[:8]
        )
        extra_auto = f" (+{len(approved_plans) - 8} more)" if len(approved_plans) > 8 else ""
        auto_section = (
            '<div style="margin-top:14px;padding:12px 14px;background:#ecfdf5;border:1px solid #a7f3d0;'
            'border-radius:6px;font-size:12px;color:#065f46;">'
            f"<strong>Auto-Approved ({len(approved_plans)}):</strong> {auto_names}{extra_auto}"
            "</div>"
        )

    prev_section = ""
    if prev_approved:
        prev_names = ", ".join(
            _esc(p.get("target_package") or p.get("root_cause_id") or "package", 40)
            for p in prev_approved[:8]
        )
        extra_prev = f" (+{len(prev_approved) - 8} more)" if len(prev_approved) > 8 else ""
        prev_section = (
            '<div style="margin-top:14px;padding:12px 14px;background:#eff6ff;border:1px solid #bfdbfe;'
            'border-radius:6px;font-size:12px;color:#1e3a8a;">'
            f"<strong>Previously Approved ({len(prev_approved)}):</strong> {prev_names}{extra_prev}"
            "</div>"
        )

    if prev_approved:
        kpi_cells = (
            '<td width="33%" style="padding:12px;background:#fef3c7;border-radius:8px;border:1px solid #fde68a;">'
            '<div style="font-size:11px;text-transform:uppercase;color:#92400e;font-weight:700;">Pending Review</div>'
            f'<div style="font-size:24px;font-weight:800;color:#78350f;">{len(pending_plans)}</div>'
            "</td>"
            '<td width="10"></td>'
            '<td width="33%" style="padding:12px;background:#eff6ff;border-radius:8px;border:1px solid #bfdbfe;">'
            '<div style="font-size:11px;text-transform:uppercase;color:#1d4ed8;font-weight:700;">Previously Approved</div>'
            f'<div style="font-size:24px;font-weight:800;color:#1e3a8a;">{len(prev_approved)}</div>'
            "</td>"
            '<td width="10"></td>'
            '<td width="33%" style="padding:12px;background:#ecfdf5;border-radius:8px;border:1px solid #a7f3d0;">'
            '<div style="font-size:11px;text-transform:uppercase;color:#065f46;font-weight:700;">Auto-Approved</div>'
            f'<div style="font-size:24px;font-weight:800;color:#064e3b;">{len(approved_plans)}</div>'
            "</td>"
        )
    else:
        kpi_cells = (
            '<td width="50%" style="padding:12px;background:#fef3c7;border-radius:8px;border:1px solid #fde68a;">'
            '<div style="font-size:11px;text-transform:uppercase;color:#92400e;font-weight:700;">Pending Review</div>'
            f'<div style="font-size:24px;font-weight:800;color:#78350f;">{len(pending_plans)}</div>'
            "</td>"
            '<td width="12"></td>'
            '<td width="50%" style="padding:12px;background:#ecfdf5;border-radius:8px;border:1px solid #a7f3d0;">'
            '<div style="font-size:11px;text-transform:uppercase;color:#065f46;font-weight:700;">Auto-Approved</div>'
            f'<div style="font-size:24px;font-weight:800;color:#064e3b;">{len(approved_plans)}</div>'
            "</td>"
        )

    actions_header = (
        '<th align="right" style="padding:8px;border-bottom:2px solid #cbd5e1;font-size:11px;'
        'text-transform:uppercase;color:#475569;">Actions</th>'
        if show_row_buttons
        else ""
    )

    pending_table = ""
    if rows_html:
        pending_table = (
            '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="border-collapse:collapse;margin-top:14px;">'
            "<thead><tr>"
            '<th align="left" style="padding:8px;border-bottom:2px solid #cbd5e1;font-size:11px;'
            'text-transform:uppercase;color:#475569;">Package</th>'
            '<th align="left" style="padding:8px;border-bottom:2px solid #cbd5e1;font-size:11px;'
            'text-transform:uppercase;color:#475569;">Target</th>'
            '<th align="left" style="padding:8px;border-bottom:2px solid #cbd5e1;font-size:11px;'
            'text-transform:uppercase;color:#475569;">Governance</th>'
            f"{actions_header}"
            "</tr></thead>"
            f"<tbody>{''.join(rows_html)}</tbody>"
            "</table>"
        )

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:24px 12px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
  <table width="100%" cellpadding="0" cellspacing="0" border="0">
    <tr>
      <td align="center">
        <table width="640" cellpadding="0" cellspacing="0" border="0" style="max-width:640px;width:100%;background:#ffffff;border-radius:10px;border:1px solid #cbd5e1;overflow:hidden;">
          <tr>
            <td style="background:#0f172a;padding:20px 24px;color:#ffffff;">
              <div style="font-size:11px;text-transform:uppercase;letter-spacing:0.08em;color:#38bdf8;font-weight:700;">VulnFlow Governance Digest</div>
              <h1 style="margin:6px 0 4px 0;font-size:20px;line-height:1.3;">Security Approval Required &mdash; {safe_repo}</h1>
              <div style="font-size:12px;color:#cbd5e1;">Run ID: <code style="color:#f8fafc;">{safe_run_id}</code> &bull; Approver Group: <strong>{safe_group}</strong></div>
            </td>
          </tr>
          <tr>
            <td style="padding:20px 24px;">
              <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:16px;">
                <tr>
                  {kpi_cells}
                </tr>
              </table>

              <div style="margin-bottom:10px;">
                {''.join(cta_buttons)}
              </div>

              {secret_notice}
              {pending_table}
              {overflow_banner}
              {prev_section}
              {auto_section}

              <div style="margin-top:20px;padding-top:14px;border-top:1px solid #e2e8f0;font-size:11px;color:#64748b;line-height:1.5;">
                Clicking Approve or Reject opens a quick confirmation page on VulnFlow so automated email link scanners cannot trigger changes.
                Links expire in 72 hours.
              </div>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""


def render_approval_digest_text(
    *,
    run_id: str,
    repo: str,
    approved_plans: List[Dict[str, Any]],
    pending_plans: List[Dict[str, Any]],
    reviewer: str,
    reviewer_group: str = "security",
    git_ref: Optional[str] = None,
    ui_base_url: str = "http://localhost:8000",
    signing_secret: Optional[str] = None,
    previously_approved_plans: Optional[List[Dict[str, Any]]] = None,
) -> str:
    """Render a plain-text fallback version of the batch approval digest."""
    base_url = (ui_base_url or "http://localhost:8000").rstrip("/")
    prev_approved = list(previously_approved_plans or [])
    pending_ids = [_plan_id(p, i) for i, p in enumerate(pending_plans)]
    review_url = f"{base_url}/approvals"
    if signing_secret and pending_ids:
        tok = create_email_action_token(
            plan_ids=pending_ids,
            action="review",
            run_id=run_id,
            repo_path=repo,
            reviewer=reviewer,
            reviewer_group=reviewer_group,
            git_ref=git_ref,
            secret=signing_secret,
        )
        review_url = _action_url(base_url, tok)

    prev_text = f" | Previously Approved: {len(prev_approved)}" if prev_approved else ""
    lines = [
        f"VulnFlow Governance Digest - {redact_secrets(repo)} ({run_id})",
        f"Approver Group: {reviewer_group}",
        f"Pending Review: {len(pending_plans)} | Auto-Approved: {len(approved_plans)}{prev_text}",
        "",
    ]
    for i, plan in enumerate(pending_plans[:MAX_INLINE_PLANS]):
        pid = _plan_id(plan, i)
        pkg = redact_secrets(str(plan.get("target_package") or plan.get("root_cause_id") or "package"))
        ver = redact_secrets(str(plan.get("target_version") or "N/A"))
        act = str(plan.get("action", "bump")).upper()
        lines.append(f"- [{pid}] {pkg}: {act} -> {ver}")
    if len(pending_plans) > MAX_INLINE_PLANS:
        lines.append(f"... and {len(pending_plans) - MAX_INLINE_PLANS} more pending plans.")
    lines.extend(["", f"Review & Approve/Reject Batch: {review_url}"])
    return "\n".join(lines)
