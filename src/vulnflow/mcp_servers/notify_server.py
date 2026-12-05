"""
src/vulnflow/mcp_servers/notify_server.py
MCP tool server sending notifications and human approval requests via Resend email, Slack, or Teams.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List, Optional

from vulnflow.core.approval_tokens import get_approval_signing_secret, is_remote_repo_slug
from vulnflow.core.redaction import redact_secrets
from vulnflow.mcp_servers.external import resend_email_bridge
from vulnflow.mcp_servers.fastmcp import FastMCP
from vulnflow.notifications.email_template import (
    render_approval_digest_html,
    render_approval_digest_text,
)

logger = logging.getLogger("vulnflow.mcp_servers.notify")

mcp = FastMCP(
    name="vulnflow-notify",
    description="MCP server dispatching approval notifications and status alerts to Email (Resend), Slack, and Teams.",
)


def _parse_group_emails() -> Dict[str, List[str]]:
    """Parse VULNFLOW_NOTIFY_GROUP_EMAILS from JSON or 'group=a@x;b@x,group2=c@x' format."""
    raw = os.getenv("VULNFLOW_NOTIFY_GROUP_EMAILS", "").strip()
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                out: Dict[str, List[str]] = {}
                for grp, val in loaded.items():
                    if isinstance(val, list):
                        emails = [str(e).strip() for e in val if str(e).strip()]
                    else:
                        emails = [e.strip() for e in str(val).replace(";", ",").split(",") if e.strip()]
                    if emails:
                        out[str(grp).strip()] = emails
                return out
        except Exception:
            return {}
    mapping: Dict[str, List[str]] = {}
    for entry in raw.split(","):
        if "=" not in entry:
            continue
        grp, addrs = entry.split("=", 1)
        emails = [e.strip() for e in addrs.split(";") if e.strip()]
        if grp.strip() and emails:
            mapping[grp.strip()] = emails
    return mapping


def _default_emails() -> List[str]:
    raw = os.getenv("VULNFLOW_NOTIFY_EMAILS", "").strip()
    return [addr.strip() for addr in raw.split(",") if addr.strip()]


def _ui_base_url() -> str:
    return (
        os.getenv("VULNFLOW_UI_BASE_URL", "").strip()
        or os.getenv("VULNFLOW_PUBLIC_URL", "").strip()
        or "http://localhost:8000"
    ).rstrip("/")


def _resolve_git_ref() -> Optional[str]:
    """Capture the CI branch name (PR head or push branch) for resume dispatch."""
    head_ref = os.getenv("GITHUB_HEAD_REF", "").strip()
    if head_ref:
        return head_ref
    ref_name = os.getenv("GITHUB_REF_NAME", "").strip()
    if ref_name and not ref_name.endswith("/merge"):
        return ref_name
    explicit = os.getenv("VULNFLOW_GIT_REF", "").strip()
    return explicit or None


class NotifyServer:
    """Tool server handling human approval dispatches and operational alerts over MCP."""

    def __init__(self) -> None:
        self.mcp = mcp
        self._dispatched_approvals: Dict[str, Dict[str, Any]] = {}
        self._counter = 100

    def approval_request(self, plan: Dict[str, Any], channel: str = "slack") -> Dict[str, Any]:
        """MCP tool: approval_request - Dispatches human authorization request to reviewers."""
        plan_id = plan.get("id") or plan.get("plan_id", f"PLAN-{self._counter}")
        pkg = plan.get("target_package") or plan.get("root_cause_id", "package")
        tgt_v = plan.get("target_version", "unknown")
        tier = plan.get("risk_tier", "review")
        base_url = os.getenv("VULNFLOW_UI_BASE_URL", "").strip().rstrip("/")
        approval_url = f"{base_url}/approvals/{plan_id}" if base_url else f"https://vulnflow.internal/approvals/{plan_id}"

        logger.info("Dispatching approval_request for plan %s (%s ➔ %s) to %s", plan_id, pkg, tgt_v, channel)

        record = {
            "status": "dispatched",
            "channel": channel,
            "plan_id": plan_id,
            "target_package": pkg,
            "target_version": tgt_v,
            "risk_tier": tier,
            "message_id": f"msg-{plan_id.lower()}",
            "approval_url": approval_url,
        }
        self._dispatched_approvals[plan_id] = record
        return record

    def _should_send_email(self, channel: str) -> bool:
        if not resend_email_bridge.is_configured():
            return False
        tokens = {
            part.strip().lower()
            for part in (os.getenv("VULNFLOW_NOTIFY_CHANNELS", "") or channel).split(",")
            if part.strip()
        }
        if tokens & {"email", "resend", "all", "auto"}:
            return True
        # When RESEND_API_KEY + recipients are configured and caller used default 'slack', still allow email
        return channel.lower() == "slack" and not os.getenv("SLACK_WEBHOOK_URL", "").strip()

    def send_run_digest(
        self,
        run_id: str,
        repo: str,
        approved_plans: list[dict[str, Any]],
        pending_plans: list[dict[str, Any]],
        channel: str = "slack",
        recipients: Optional[List[str]] = None,
        previously_approved_plans: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """
        MCP tool: send_run_digest - Dispatches a consolidated digest via Resend HTML email
        and/or Slack/local record.
        """
        prev_approved = list(previously_approved_plans or [])
        logger.info(
            "Dispatching consolidated run digest for %s (auto_approved=%d, previously_approved=%d, pending=%d) to %s",
            run_id,
            len(approved_plans),
            len(prev_approved),
            len(pending_plans),
            channel,
        )

        pending_items = []
        for p in pending_plans:
            pid = p.get("id") or p.get("plan_id", "PLAN")
            pkg = redact_secrets(str(p.get("target_package") or p.get("root_cause_id", "package")))
            ver = redact_secrets(str(p.get("target_version", "")))
            action = p.get("action", "fix")
            pending_items.append({"plan_id": pid, "package": pkg, "version": ver, "action": action})

        email_deliveries: List[Dict[str, Any]] = []
        if pending_plans and self._should_send_email(channel):
            signing_secret = get_approval_signing_secret() or None
            base_url = _ui_base_url()
            group_map = _parse_group_emails()
            fallback_recipients = recipients or _default_emails()

            dispatch_targets: List[tuple[str, List[str]]] = []
            if group_map and not recipients:
                for grp, addrs in group_map.items():
                    dispatch_targets.append((grp, addrs))
            elif fallback_recipients:
                default_group = (
                    os.getenv("VULNFLOW_APPROVER_GROUPS", "security").split(",")[0].strip()
                    or "security"
                )
                dispatch_targets.append((default_group, fallback_recipients))

            subject = redact_secrets(
                f"[VulnFlow] {len(pending_plans)} Remediation Plan(s) Awaiting Approval ({repo})"
            )
            configured_slug = (
                os.getenv("VULNFLOW_REPOSITORY", "").strip()
                or os.getenv("GITHUB_REPOSITORY", "").strip()
            )
            token_repo = (
                configured_slug
                if configured_slug and is_remote_repo_slug(configured_slug)
                else repo
            )
            display_repo = configured_slug or repo
            git_ref = _resolve_git_ref()
            for grp, addrs in dispatch_targets:
                # When multiple reviewers belong to a group and signed tokens are enabled,
                # issue per-recipient emails so each link is bound to a specific reviewer identity.
                recipient_batches = (
                    [[addr] for addr in addrs]
                    if signing_secret and len(addrs) > 1
                    else [addrs]
                )
                for target_addrs in recipient_batches:
                    reviewer_identity = target_addrs[0] if len(target_addrs) == 1 else f"{grp}-approver"
                    html_body = render_approval_digest_html(
                        run_id=run_id,
                        repo=token_repo,
                        approved_plans=approved_plans,
                        previously_approved_plans=prev_approved,
                        pending_plans=pending_plans,
                        reviewer=reviewer_identity,
                        reviewer_group=grp,
                        git_ref=git_ref,
                        ui_base_url=base_url,
                        signing_secret=signing_secret,
                    )
                    text_body = render_approval_digest_text(
                        run_id=run_id,
                        repo=token_repo,
                        approved_plans=approved_plans,
                        previously_approved_plans=prev_approved,
                        pending_plans=pending_plans,
                        reviewer=reviewer_identity,
                        reviewer_group=grp,
                        git_ref=git_ref,
                        ui_base_url=base_url,
                        signing_secret=signing_secret,
                    )
                    subject = redact_secrets(
                        f"[VulnFlow] {len(pending_plans)} Remediation Plan(s) Awaiting Approval ({display_repo})"
                    )
                    res = resend_email_bridge.send_email(
                        to=target_addrs,
                        subject=subject,
                        html=html_body,
                        text=text_body,
                    )
                    res["reviewer_group"] = grp
                    email_deliveries.append(res)

        safe_repo = redact_secrets(str(repo))
        prev_suffix = f", {len(prev_approved)} previously approved" if prev_approved else ""
        record: Dict[str, Any] = {
            "status": "dispatched",
            "channel": "resend" if any(d.get("status") == "sent" for d in email_deliveries) else channel,
            "run_id": run_id,
            "repo": safe_repo,
            "auto_approved_count": len(approved_plans),
            "previously_approved_count": len(prev_approved),
            "pending_review_count": len(pending_plans),
            "pending_plans": pending_items,
            "digest_message": (
                f"🛡️ VulnFlow Governance Digest for {safe_repo}: "
                f"{len(approved_plans)} auto-approved{prev_suffix}, {len(pending_plans)} awaiting review."
            ),
        }
        if email_deliveries:
            record["email_delivery"] = email_deliveries
        self._dispatched_approvals[f"digest-{run_id}"] = record
        return record

    def notify_send(self, message: str, channel: str = "slack", level: str = "info") -> Dict[str, Any]:
        """MCP tool: notify_send - Sends operational notification message."""
        safe_msg = redact_secrets(message)
        logger.info("Notification [%s] via %s: %s", level.upper(), channel, safe_msg)
        return {
            "status": "delivered",
            "channel": channel,
            "level": level,
            "message": safe_msg,
        }


notify_server = NotifyServer()


@mcp.tool(
    name="approval_request",
    description="Dispatches a human review and sign-off notification card to Slack or Email for review-tier plans.",
)
def approval_request(plan: Dict[str, Any], channel: str = "slack") -> Dict[str, Any]:
    return notify_server.approval_request(plan, channel)


@mcp.tool(
    name="send_run_digest",
    description="Dispatches a single consolidated run digest card to Email (Resend) or Slack summarizing auto-approved vs review-tier plans.",
)
def send_run_digest(
    run_id: str,
    repo: str,
    approved_plans: list[dict[str, Any]],
    pending_plans: list[dict[str, Any]],
    channel: str = "slack",
) -> dict[str, Any]:
    return notify_server.send_run_digest(run_id, repo, approved_plans, pending_plans, channel)


@mcp.tool(
    name="notify_send",
    description="Sends general alerts or status updates to configured notification channels.",
)
def notify_send(message: str, channel: str = "slack", level: str = "info") -> Dict[str, Any]:
    return notify_server.notify_send(message, channel, level)


if __name__ == "__main__":
    mcp.run()
