"""
src/vulnflow/notifications/__init__.py
Notification templates and delivery helpers for VulnFlow.
"""

from vulnflow.notifications.email_template import (
    render_approval_digest_html,
    render_approval_digest_text,
)

__all__ = ["render_approval_digest_html", "render_approval_digest_text"]
