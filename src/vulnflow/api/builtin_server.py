"""
src/vulnflow/api/builtin_server.py
Zero-dependency, multi-threaded HTTP server for VulnFlow Web Dashboard and API.
Runs out of the box with Python standard library (no uvicorn or fastapi required).
"""

from __future__ import annotations

import http.server
import json
import logging
import mimetypes
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from pydantic import BaseModel, ValidationError

# Ensure project root is in sys.path
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from api.routes.approvals import (
    authorize_api_approval_actor,
    execute_email_action,
    get_approval_detail,
    get_approval_queue,
    get_approval_summary,
    render_email_action_confirmation_html,
    submit_approval,
    submit_batch_approval,
    validate_approval_repo_target,
)
from api.routes.auth import (
    AuthHttpResponse,
    handle_auth_callback,
    handle_auth_login,
    handle_auth_logout,
    handle_auth_otp_send,
    handle_auth_otp_verify,
    handle_auth_session,
)
from api.routes.copilot import ask_workspace_copilot
from api.routes.events import get_events_config, iter_sse_events, parse_last_event_id
from api.routes.graph import get_graph_data
from api.routes.metrics import (
    ask_executive_copilot,
    generate_executive_brief,
    get_metrics,
)
from api.routes.runs import (
    RunQueueFull,
    enqueue_run,
    get_run,
    get_run_report,
    get_run_section,
    list_runs_paginated,
)
from api.security import (
    MAX_REQUEST_BYTES,
    ApiSecurityError,
    configured_cors_origins,
    mutation_authorized,
    validate_repo_path,
    validate_run_payload,
    webhook_signature_valid,
)
from vulnflow.contracts.approval import (
    ApprovalDecisionRequest,
    BatchApprovalDecisionRequest,
)

logger = logging.getLogger("vulnflow.api.server")


class VulnFlowBuiltinHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler routing /api/* calls and serving static UI assets."""

    server_version = "VulnFlow-Server/1.0"
    dist_dir: Path = Path()

    def log_message(self, format: str, *args: Any) -> None:
        """Redirect request logging to python logging module at DEBUG level."""
        logger.debug("%s - %s", self.address_string(), format % args)

    def _set_cors_headers(
        self,
        content_type: str = "application/json",
        length: int = 0,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        request_origin = self.headers.get("Origin", "")
        allowed_origins = configured_cors_origins()
        if request_origin in allowed_origins:
            self.send_header("Access-Control-Allow-Origin", request_origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
        self.send_header(
            "Access-Control-Allow-Methods", "GET, POST, OPTIONS"
        )
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-VulnFlow-Signature, Last-Event-ID",
        )
        for hdr_name, hdr_val in extra_headers or []:
            self.send_header(hdr_name, hdr_val)
        self.end_headers()

    def _send_json(self, status: int, data: Any) -> None:
        if isinstance(data, BaseModel):
            data = data.model_dump(mode="json", by_alias=True, exclude_none=True)
        raw = json.dumps(data, default=str).encode("utf-8")
        self.send_response(status)
        self._set_cors_headers(
            content_type="application/json; charset=utf-8", length=len(raw)
        )
        self.wfile.write(raw)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self._set_cors_headers(
            content_type=content_type, length=len(body), extra_headers=extra_headers
        )
        if body:
            self.wfile.write(body)

    def _send_auth_response(self, auth_resp: AuthHttpResponse) -> None:
        self._send_bytes(
            auth_resp.status_code,
            auth_resp.body,
            auth_resp.content_type,
            extra_headers=auth_resp.headers,
        )

    def do_OPTIONS(self) -> None:
        """Handle CORS pre-flight requests."""
        self.send_response(200)
        self._set_cors_headers(content_type="text/plain", length=0)

    def do_GET(self) -> None:
        """Handle GET requests for API endpoints and static frontend assets."""
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        params = parse_qs(parsed.query)

        try:
            # 1. Health check
            if path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "healthy",
                        "service": "vulnflow-api",
                        "engine": "builtin",
                    },
                )
                return

            # 2. List runs (server-paginated lightweight summaries)
            if path == "/api/runs":
                limit = int(params.get("limit", [10])[0])
                page = int(params.get("page", [1])[0])
                offset_raw = params.get("offset", [None])[0]
                offset = int(offset_raw) if offset_raw is not None else None
                status_filter = params.get("status", [None])[0]
                repo_filter = params.get("repo", [None])[0]
                query_text = params.get("q", [None])[0]
                self._send_json(
                    200,
                    list_runs_paginated(
                        page=page,
                        limit=limit,
                        offset=offset,
                        status=status_filter,
                        repo=repo_filter,
                        query=query_text,
                    ),
                )
                return

            if path == "/api/metrics":
                limit = int(params.get("limit", [500])[0])
                self._send_json(200, get_metrics(limit=limit))
                return

            # 3. Single run report and on-demand run sections
            if path.startswith("/api/runs/"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    _, _, run_id, subresource = parts
                    if subresource == "report":
                        report = get_run_report(run_id)
                        if report:
                            self._send_json(200, {"run_id": run_id, "report": report})
                        else:
                            self._send_json(
                                404, {"detail": f"Report for run {run_id} not found"}
                            )
                        return
                    section_data = get_run_section(
                        run_id,
                        subresource,
                        offset=int(params.get("offset", [0])[0]),
                        limit=int(params.get("limit", [10])[0]),
                        severity=params.get("severity", [None])[0],
                    )
                    if section_data is not None:
                        self._send_json(200, section_data)
                    else:
                        self._send_json(
                            404, {"detail": f"Run section {subresource} for {run_id} not found"}
                        )
                    return

                if len(parts) == 3:
                    run_id = parts[2]
                    run_data = get_run(run_id)
                    if run_data:
                        self._send_json(200, run_data)
                    else:
                        self._send_json(404, {"detail": f"Run {run_id} not found"})
                    return

            # 5. Auth routes
            if path == "/api/auth/session":
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                self._send_auth_response(handle_auth_session(req_headers))
                return
            if path == "/api/auth/login":
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                self._send_auth_response(
                    handle_auth_login(
                        next_path=params.get("next", ["/#/approval"])[0],
                        provider=params.get("provider", [""])[0] or None,
                        headers=req_headers,
                    )
                )
                return
            if path == "/api/auth/callback":
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                self._send_auth_response(
                    handle_auth_callback(
                        code=params.get("code", [""])[0],
                        state=params.get("state", [""])[0],
                        error=params.get("error", [""])[0],
                        headers=req_headers,
                    )
                )
                return

            # 5a. Lightweight approval summary, full queue, and on-demand approval detail
            if path == "/api/approvals/summary":
                repo = params.get("repo", [""])[0]
                summary = get_approval_summary(
                    repo_path=validate_approval_repo_target(repo) if repo else None
                )
                self._send_json(200, summary)
                return

            if path == "/api/approvals":
                repo = params.get("repo", [""])[0]
                response = get_approval_queue(
                    repo_path=validate_approval_repo_target(repo) if repo else None
                )
                self._send_json(200, response)
                return

            # 5b. Signed email-action confirmation page
            if path == "/api/approvals/email-action":
                token = params.get("token", [""])[0]
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                status_code, html_body = render_email_action_confirmation_html(
                    token, headers=req_headers
                )
                self._send_bytes(
                    status_code, html_body.encode("utf-8"), "text/html; charset=utf-8"
                )
                return

            if path.startswith("/api/approvals/"):
                plan_id = path.strip("/").split("/")[-1]
                repo = params.get("repo", [""])[0]
                detail = get_approval_detail(
                    plan_id,
                    repo_path=validate_approval_repo_target(repo) if repo else None,
                )
                if detail is None:
                    self._send_json(404, {"detail": f"Approval {plan_id} not found"})
                else:
                    self._send_json(200, detail)
                return

            # 5c. Lightweight realtime events config & SSE stream
            if path == "/api/events/config":
                self._send_json(200, get_events_config())
                return

            if path == "/api/events/stream":
                last_id = parse_last_event_id(
                    self.headers.get("Last-Event-ID") or params.get("lastEventId", [None])[0]
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache, no-transform")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                request_origin = self.headers.get("Origin", "")
                if request_origin in configured_cors_origins():
                    self.send_header("Access-Control-Allow-Origin", request_origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                    self.send_header("Vary", "Origin")
                self.end_headers()
                try:
                    for chunk in iter_sse_events(last_event_id=last_id):
                        self.wfile.write(chunk)
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return

            # 6. Graph data
            if path == "/api/graph":
                pkg = params.get("package", ["npm:lodash"])[0]
                repo = params.get("repo", ["workspace"])[0]
                if repo != "workspace":
                    repo = validate_repo_path(repo)
                self._send_json(200, get_graph_data(package=pkg, repo=repo))
                return

            # 7. Static files and SPA fallback
            self._serve_static_or_spa(path)

        except ApiSecurityError as exc:
            self._send_json(422, {"error": str(exc)})
        except Exception as exc:
            logger.exception("Error handling GET %s: %s", path, exc)
            self._send_json(500, {"error": str(exc)})

    def do_POST(self) -> None:
        """Handle POST requests for API actions."""
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        try:
            content_len = int(self.headers.get("Content-Length", 0))
            if content_len > MAX_REQUEST_BYTES:
                self.close_connection = True
                self._send_json(413, {"error": "Payload too large"})
                return
            raw_body = self.rfile.read(content_len) if content_len > 0 else b"{}"

            # 1. Trigger run
            if path == "/api/runs":
                if not mutation_authorized(
                    {key.lower(): value for key, value in self.headers.items()}
                ):
                    self._send_json(401, {"error": "Unauthorized"})
                    return
                res = enqueue_run(validate_run_payload(json.loads(raw_body)))
                self._send_json(202, res)
                return

            # 2. Scanner Webhook
            if path == "/api/webhooks":
                if not webhook_signature_valid(
                    raw_body, self.headers.get("X-VulnFlow-Signature")
                ):
                    self._send_json(401, {"error": "Invalid signature"})
                    return
                res = enqueue_run(validate_run_payload(json.loads(raw_body)))
                self._send_json(202, res)
                return

            # 2b. Auth mutations
            if path == "/api/auth/logout":
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                self._send_auth_response(handle_auth_logout(req_headers))
                return
            if path == "/api/auth/otp/send":
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                self._send_auth_response(handle_auth_otp_send(raw_body, req_headers))
                return
            if path == "/api/auth/otp/verify":
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                self._send_auth_response(handle_auth_otp_verify(raw_body, req_headers))
                return

            # 2c. Executive metrics brief & copilot
            if path == "/api/metrics/executive-brief":
                body = json.loads(raw_body.decode("utf-8") or "{}") if raw_body else {}
                limit = int(body.get("limit", 500)) if isinstance(body.get("limit"), int) else 500
                self._send_json(
                    200,
                    generate_executive_brief(
                        limit=limit,
                        force_refresh=bool(body.get("force_refresh", False)),
                        assumptions=body.get("assumptions") if isinstance(body.get("assumptions"), dict) else None,
                    ),
                )
                return
            if path == "/api/metrics/ask":
                body = json.loads(raw_body.decode("utf-8") or "{}") if raw_body else {}
                limit = int(body.get("limit", 500)) if isinstance(body.get("limit"), int) else 500
                self._send_json(
                    200,
                    ask_executive_copilot(
                        question=str(body.get("question", "")),
                        limit=limit,
                        assumptions=body.get("assumptions") if isinstance(body.get("assumptions"), dict) else None,
                    ),
                )
                return
            if path == "/api/copilot/ask":
                body = json.loads(raw_body.decode("utf-8") or "{}") if raw_body else {}
                run_id = str(body["run_id"]).strip() if body.get("run_id") else None
                plan_id = str(body["plan_id"]).strip() if body.get("plan_id") else None
                self._send_json(
                    200,
                    ask_workspace_copilot(
                        question=str(body.get("question", "")),
                        run_id=run_id,
                        plan_id=plan_id,
                    ),
                )
                return

            # 3. Signed email-action submission (protected by HMAC token + configurable SSO)
            if path == "/api/approvals/email-action":
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                ctype = req_headers.get("content-type", "").lower()
                if "application/json" in ctype:
                    body = json.loads(raw_body.decode("utf-8") or "{}")
                    token = str(body.get("token", ""))
                    decision = body.get("decision")
                    selected = body.get("plan_ids") or body.get("selected_plan_ids")
                    reason = body.get("reason")
                else:
                    form = parse_qs(raw_body.decode("utf-8", errors="replace"))
                    token = form.get("token", [""])[0]
                    decision = form.get("decision", [None])[0]
                    selected = form.get("plan_id") or None
                    reason = form.get("reason", [None])[0]
                status_code, data, html_body = execute_email_action(
                    token=token,
                    decision=decision,
                    selected_plan_ids=list(selected) if selected else None,
                    reason=reason,
                    headers=req_headers,
                )
                if "application/json" in req_headers.get("accept", "").lower() or "application/json" in ctype:
                    self._send_json(status_code, data)
                else:
                    self._send_bytes(
                        status_code, html_body.encode("utf-8"), "text/html; charset=utf-8"
                    )
                return

            # 4a. Batch approve coupled plans
            if path == "/api/approvals/batch":
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                try:
                    batch_model = BatchApprovalDecisionRequest.model_validate_json(raw_body)
                except ValidationError as exc:
                    self._send_json(422, {"detail": exc.errors()})
                    return
                repo_target = validate_approval_repo_target(batch_model.repo_path)
                auth_status, effective_reviewer, auth_err = authorize_api_approval_actor(
                    headers=req_headers,
                    reviewer_group=batch_model.reviewer_group,
                    repo_path=repo_target,
                    requested_reviewer=batch_model.reviewer,
                    api_token_authorized=mutation_authorized(req_headers),
                )
                if auth_status != 200:
                    self._send_json(auth_status, {"error": auth_err})
                    return
                batch_res = submit_batch_approval(
                    plan_ids=batch_model.plan_ids,
                    approved=batch_model.approved,
                    reviewer=effective_reviewer,
                    reviewer_group=batch_model.reviewer_group,
                    reason=batch_model.reason,
                    repo_path=repo_target,
                    run_id=batch_model.run_id,
                    resume=batch_model.resume,
                )
                self._send_json(200, batch_res)
                return

            # 4. Approve plan
            if path.startswith("/api/approvals/"):
                req_headers = {key.lower(): value for key, value in self.headers.items()}
                plan_id = path.strip("/").split("/")[-1]
                try:
                    request_model = ApprovalDecisionRequest.model_validate_json(raw_body)
                except ValidationError as exc:
                    self._send_json(422, {"detail": exc.errors()})
                    return
                repo_target = validate_approval_repo_target(request_model.repo_path)
                auth_status, effective_reviewer, auth_err = authorize_api_approval_actor(
                    headers=req_headers,
                    reviewer_group=request_model.reviewer_group,
                    repo_path=repo_target,
                    requested_reviewer=request_model.reviewer,
                    api_token_authorized=mutation_authorized(req_headers),
                )
                if auth_status != 200:
                    self._send_json(auth_status, {"error": auth_err})
                    return
                approval = submit_approval(
                    plan_id=plan_id,
                    approved=request_model.approved,
                    reviewer=effective_reviewer,
                    reviewer_group=request_model.reviewer_group,
                    reason=request_model.reason,
                    repo_path=repo_target,
                    resume=request_model.resume,
                )
                self._send_json(200, approval)
                return

            self._send_json(404, {"error": "Endpoint not found", "path": path})

        except RunQueueFull as exc:
            self._send_json(503, {"error": str(exc)})
        except (ApiSecurityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(422, {"error": str(exc)})
        except Exception as exc:
            logger.exception("Error handling POST %s: %s", path, exc)
            self._send_json(500, {"error": str(exc)})

    def _serve_static_or_spa(self, path: str) -> None:
        """Serve built static assets or fallback to index.html for client-side routing."""
        dist = self.dist_dir

        if not dist.exists() or not (dist / "index.html").exists():
            placeholder = """<!DOCTYPE html>
<html>
<head><title>VulnFlow Control Plane</title></head>
<body style="font-family:sans-serif;padding:3rem;background:#0b0f19;color:#e2e8f0;">
    <h1 style="color:#38bdf8;">🛡️ VulnFlow AI Engine</h1>
    <p>API is active and running on built-in server.</p>
    <p>To access the full Web Dashboard, build the frontend UI: <code>cd ui && npm run build</code>.</p>
    <div style="margin-top:1.5rem;">
        <a href="/api/runs" style="color:#38bdf8;margin-right:1rem;">Recent Runs JSON</a>
        <a href="/api/approvals" style="color:#38bdf8;">Pending Approvals JSON</a>
    </div>
</body>
</html>"""
            self._send_bytes(
                200, placeholder.encode("utf-8"), "text/html; charset=utf-8"
            )
            return

        rel = path.lstrip("/")
        target_file = (dist / rel if rel else dist / "index.html").resolve()
        if not target_file.is_relative_to(dist.resolve()):
            self._send_json(404, {"error": "Not found"})
            return

        # If requesting a specific file that exists, serve it
        if target_file.is_file():
            ctype, _ = mimetypes.guess_type(str(target_file))
            content_type = ctype or "application/octet-stream"
            if target_file.suffix == ".html":
                content_type = "text/html; charset=utf-8"
            elif target_file.suffix == ".js":
                content_type = "application/javascript; charset=utf-8"
            elif target_file.suffix == ".css":
                content_type = "text/css; charset=utf-8"
            elif target_file.suffix == ".svg":
                content_type = "image/svg+xml"

            self._send_bytes(200, target_file.read_bytes(), content_type)
            return

        # Otherwise SPA fallback (return index.html)
        index_file = dist / "index.html"
        self._send_bytes(200, index_file.read_bytes(), "text/html; charset=utf-8")


def run_builtin_server(
    host: str = "0.0.0.0", port: int = 8000, dist_dir: Path | None = None
) -> None:
    """Start the multi-threaded HTTP server."""
    if dist_dir is None:
        repo_root = Path(__file__).resolve().parent.parent.parent.parent
        dist_dir = repo_root / "ui" / "dist"

    VulnFlowBuiltinHandler.dist_dir = dist_dir

    server = http.server.ThreadingHTTPServer((host, port), VulnFlowBuiltinHandler)
    server.daemon_threads = True
    try:
        server.serve_forever()
    finally:
        server.server_close()
