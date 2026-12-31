"""
api/main.py
FastAPI application initialization, middleware setup, and route registration.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

# Automatically inject src/ and project root into sys.path
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
for _p in (str(_SRC_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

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
from api.routes.events import (
    async_iter_sse_events,
    get_events_config,
    parse_last_event_id,
)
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
    RequestBodyTooLarge,
    configured_cors_origins,
    mutation_authorized,
    validate_repo_path,
    validate_run_payload,
    webhook_signature_valid,
)
from vulnflow.contracts.approval import (
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    BatchApprovalDecisionRequest,
    PendingApprovalDetailResponse,
    PendingApprovalListResponse,
    PendingApprovalSummaryListResponse,
)

logger = logging.getLogger("vulnflow.api")


def _configure_vulnflow_logging() -> None:
    """Ensure vulnflow.* INFO/WARNING logs emit even when launched via uvicorn directly."""
    vf_logger = logging.getLogger("vulnflow")
    if vf_logger.level == logging.NOTSET:
        vf_logger.setLevel(logging.INFO)
    if not vf_logger.handlers and not logging.getLogger().handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        vf_logger.addHandler(handler)
        vf_logger.propagate = False


_configure_vulnflow_logging()


async def _bounded_request_body(request: Any) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_REQUEST_BYTES:
            raise RequestBodyTooLarge("Payload is too large")
        body.extend(chunk)
    return bytes(body)

try:
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.middleware.cors import CORSMiddleware

    app = FastAPI(
        title="VulnFlow AI API",
        version="1.0.0",
        description="Autonomous vulnerability remediation platform API",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=configured_cors_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-VulnFlow-Signature", "Last-Event-ID"],
    )

    def _fastapi_auth_response(auth_resp: AuthHttpResponse) -> Any:
        from fastapi.responses import Response

        resp = Response(
            content=auth_resp.body,
            status_code=auth_resp.status_code,
            media_type=auth_resp.content_type.split(";")[0],
        )
        for hdr_name, hdr_val in auth_resp.headers:
            resp.headers.append(hdr_name, hdr_val)
        return resp

    @app.get("/api/auth/session")
    def api_auth_session(request: Request) -> Any:
        return _fastapi_auth_response(handle_auth_session(request.headers))

    @app.get("/api/auth/login")
    def api_auth_login(
        request: Request, next: str = "/#/approval", provider: str = ""
    ) -> Any:
        return _fastapi_auth_response(
            handle_auth_login(
                next_path=next,
                provider=provider or None,
                headers=request.headers,
            )
        )

    @app.get("/api/auth/callback")
    def api_auth_callback(
        request: Request, code: str = "", state: str = "", error: str = ""
    ) -> Any:
        return _fastapi_auth_response(
            handle_auth_callback(
                code=code,
                state=state,
                error=error,
                headers=request.headers,
            )
        )

    @app.post("/api/auth/logout")
    def api_auth_logout(request: Request) -> Any:
        return _fastapi_auth_response(handle_auth_logout(request.headers))

    @app.post("/api/auth/otp/send")
    async def api_auth_otp_send(request: Request) -> Any:
        try:
            raw = await _bounded_request_body(request)
        except RequestBodyTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        return _fastapi_auth_response(handle_auth_otp_send(raw, request.headers))

    @app.post("/api/auth/otp/verify")
    async def api_auth_otp_verify(request: Request) -> Any:
        try:
            raw = await _bounded_request_body(request)
        except RequestBodyTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        return _fastapi_auth_response(handle_auth_otp_verify(raw, request.headers))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "healthy", "service": "vulnflow-api"}

    @app.get("/api/runs")
    def api_list_runs(
        limit: int = 10,
        page: int = 1,
        offset: int | None = None,
        status: str | None = None,
        repo: str | None = None,
        q: str | None = None,
    ) -> dict[str, Any]:
        return list_runs_paginated(
            page=page,
            limit=limit,
            offset=offset,
            status=status,
            repo=repo,
            query=q,
        )

    @app.get("/api/metrics")
    def api_metrics(limit: int = 500) -> dict[str, Any]:
        return get_metrics(limit=limit)

    @app.post("/api/metrics/executive-brief")
    async def api_metrics_executive_brief(request: Request) -> dict[str, Any]:
        try:
            raw = await _bounded_request_body(request)
            body = json.loads(raw.decode("utf-8") or "{}") if raw else {}
        except RequestBodyTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=422, detail="JSON object expected")
        limit = int(body.get("limit", 500)) if isinstance(body.get("limit"), int) else 500
        return generate_executive_brief(
            limit=limit,
            force_refresh=bool(body.get("force_refresh", False)),
            assumptions=body.get("assumptions") if isinstance(body.get("assumptions"), dict) else None,
        )

    @app.post("/api/metrics/ask")
    async def api_metrics_ask(request: Request) -> dict[str, Any]:
        try:
            raw = await _bounded_request_body(request)
            body = json.loads(raw.decode("utf-8") or "{}") if raw else {}
        except RequestBodyTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=422, detail="JSON object expected")
        limit = int(body.get("limit", 500)) if isinstance(body.get("limit"), int) else 500
        return ask_executive_copilot(
            question=str(body.get("question", "")),
            limit=limit,
            assumptions=body.get("assumptions") if isinstance(body.get("assumptions"), dict) else None,
        )

    @app.post("/api/copilot/ask")
    async def api_copilot_ask(request: Request) -> dict[str, Any]:
        try:
            raw = await _bounded_request_body(request)
            body = json.loads(raw.decode("utf-8") or "{}") if raw else {}
        except RequestBodyTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=422, detail="JSON object expected")
        run_id = str(body["run_id"]).strip() if body.get("run_id") else None
        plan_id = str(body["plan_id"]).strip() if body.get("plan_id") else None
        return ask_workspace_copilot(
            question=str(body.get("question", "")),
            run_id=run_id,
            plan_id=plan_id,
        )

    @app.get("/api/runs/{run_id}")
    def api_get_run(run_id: str) -> dict[str, Any]:
        run = get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail=f"Run {run_id} not found")
        return run

    @app.get("/api/runs/{run_id}/report")
    def api_get_run_report(run_id: str) -> dict[str, Any]:
        report = get_run_report(run_id)
        if not report:
            raise HTTPException(
                status_code=404, detail=f"Report for run {run_id} not found"
            )
        return {"run_id": run_id, "report": report}

    @app.get("/api/runs/{run_id}/{section}")
    def api_get_run_section(
        run_id: str,
        section: str,
        offset: int = 0,
        limit: int = 10,
        severity: str | None = None,
    ) -> dict[str, Any]:
        payload = get_run_section(
            run_id,
            section,
            offset=offset,
            limit=limit,
            severity=severity,
        )
        if payload is None:
            raise HTTPException(
                status_code=404, detail=f"Section {section} for run {run_id} not found"
            )
        return payload

    @app.post("/api/runs", status_code=202)
    async def api_trigger_run(request: Request) -> dict[str, Any]:
        if not mutation_authorized(request.headers):
            raise HTTPException(status_code=401, detail="Valid API bearer token required")
        try:
            payload = validate_run_payload(json.loads(await _bounded_request_body(request)))
        except RequestBodyTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except (ApiSecurityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            return enqueue_run(payload)
        except RunQueueFull as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/api/webhooks", status_code=202)
    async def api_webhook(request: Request) -> dict[str, Any]:
        try:
            raw_body = await _bounded_request_body(request)
        except RequestBodyTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        if not webhook_signature_valid(
            raw_body, request.headers.get("x-vulnflow-signature")
        ):
            raise HTTPException(status_code=401, detail="Invalid webhook signature")
        try:
            payload = validate_run_payload(json.loads(raw_body.decode("utf-8")))
        except (ApiSecurityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            return enqueue_run(payload)
        except RunQueueFull as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.get("/api/approvals/summary", response_model=PendingApprovalSummaryListResponse)
    def api_list_approval_summaries(repo: str = "") -> PendingApprovalSummaryListResponse:
        try:
            repo_path = validate_approval_repo_target(repo) if repo else None
        except ApiSecurityError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return get_approval_summary(repo_path=repo_path)

    @app.get("/api/approvals", response_model=PendingApprovalListResponse)
    def api_list_approvals(repo: str = "") -> PendingApprovalListResponse:
        try:
            repo_path = validate_approval_repo_target(repo) if repo else None
        except ApiSecurityError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return get_approval_queue(repo_path=repo_path)

    @app.get("/api/approvals/email-action")
    def api_email_action_form(request: Request, token: str = "") -> Any:
        from fastapi.responses import HTMLResponse

        req_headers = {key.lower(): value for key, value in request.headers.items()}
        status_code, html_body = render_email_action_confirmation_html(
            token, headers=req_headers
        )
        return HTMLResponse(content=html_body, status_code=status_code)

    @app.get("/api/approvals/{plan_id}", response_model=PendingApprovalDetailResponse)
    def api_get_approval_detail(plan_id: str, repo: str = "") -> PendingApprovalDetailResponse:
        try:
            repo_path = validate_approval_repo_target(repo) if repo else None
        except ApiSecurityError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        detail = get_approval_detail(plan_id, repo_path=repo_path)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"Approval {plan_id} not found")
        return detail

    @app.get("/api/events/config")
    def api_events_config() -> dict[str, Any]:
        return get_events_config()

    @app.get("/api/events/stream")
    def api_events_stream(request: Request, lastEventId: str = "") -> Any:
        from fastapi.responses import StreamingResponse

        last_id = parse_last_event_id(
            request.headers.get("last-event-id") or lastEventId
        )
        return StreamingResponse(
            async_iter_sse_events(last_event_id=last_id),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-transform",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/approvals/email-action")
    async def api_email_action_submit(request: Request) -> Any:
        from urllib.parse import parse_qs
        from fastapi.responses import HTMLResponse, JSONResponse

        try:
            raw = await _bounded_request_body(request)
        except RequestBodyTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc

        req_headers = {key.lower(): value for key, value in request.headers.items()}
        ctype = req_headers.get("content-type", "").lower()
        if "application/json" in ctype:
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            token = str(body.get("token", ""))
            decision = body.get("decision")
            selected = body.get("plan_ids") or body.get("selected_plan_ids")
            reason = body.get("reason")
        else:
            form = parse_qs(raw.decode("utf-8", errors="replace"))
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
            return JSONResponse(content=data, status_code=status_code)
        return HTMLResponse(content=html_body, status_code=status_code)

    @app.post("/api/approvals/batch")
    def api_batch_approval(
        body: BatchApprovalDecisionRequest, request: Request
    ) -> dict[str, Any]:
        try:
            repo_path = validate_approval_repo_target(body.repo_path)
        except ApiSecurityError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        req_headers = {key.lower(): value for key, value in request.headers.items()}
        auth_status, effective_reviewer, auth_err = authorize_api_approval_actor(
            headers=req_headers,
            reviewer_group=body.reviewer_group,
            repo_path=repo_path,
            requested_reviewer=body.reviewer,
            api_token_authorized=mutation_authorized(req_headers),
        )
        if auth_status != 200:
            raise HTTPException(status_code=auth_status, detail=auth_err)
        return submit_batch_approval(
            plan_ids=body.plan_ids,
            approved=body.approved,
            reviewer=effective_reviewer,
            reviewer_group=body.reviewer_group,
            reason=body.reason,
            repo_path=repo_path,
            run_id=body.run_id,
            resume=body.resume,
        )

    @app.post("/api/approvals/{plan_id}", response_model=ApprovalDecisionResponse)
    def api_approval(
        plan_id: str, body: ApprovalDecisionRequest, request: Request
    ) -> ApprovalDecisionResponse:
        try:
            repo_path = validate_approval_repo_target(body.repo_path)
        except ApiSecurityError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        req_headers = {key.lower(): value for key, value in request.headers.items()}
        auth_status, effective_reviewer, auth_err = authorize_api_approval_actor(
            headers=req_headers,
            reviewer_group=body.reviewer_group,
            repo_path=repo_path,
            requested_reviewer=body.reviewer,
            api_token_authorized=mutation_authorized(req_headers),
        )
        if auth_status != 200:
            raise HTTPException(status_code=auth_status, detail=auth_err)
        return submit_approval(
            plan_id=plan_id,
            approved=body.approved,
            reviewer=effective_reviewer,
            reviewer_group=body.reviewer_group,
            reason=body.reason,
            repo_path=repo_path,
            resume=body.resume,
        )

    @app.get("/api/graph")
    def api_graph(
        package: str = "npm:lodash", repo: str = "workspace"
    ) -> dict[str, Any]:
        try:
            repo = validate_repo_path(repo) if repo != "workspace" else "workspace"
        except ApiSecurityError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return get_graph_data(package=package, repo=repo)

    # Mount static frontend dashboard build if available
    _UI_DIST = _REPO_ROOT / "ui" / "dist"
    if _UI_DIST.exists() and (_UI_DIST / "index.html").exists():
        try:
            from fastapi.staticfiles import StaticFiles

            app.mount(
                "/", StaticFiles(directory=str(_UI_DIST), html=True), name="static_ui"
            )
            logger.info("Mounted static UI dashboard from %s", _UI_DIST)
        except Exception as _e:
            logger.warning("Could not mount static UI files: %s", _e)
    else:
        from fastapi.responses import HTMLResponse

        @app.get("/", response_class=HTMLResponse)
        def ui_placeholder() -> str:
            return """
            <!DOCTYPE html>
            <html>
            <head><title>VulnFlow Control Plane</title></head>
            <body style="font-family:sans-serif;padding:3rem;background:#0b0f19;color:#e2e8f0;">
                <h1 style="color:#38bdf8;">🛡️ VulnFlow AI Engine</h1>
                <p>Backend API is active and running.</p>
                <p>To access the Web Dashboard, build the UI bundle with: <code>cd ui && npm run build</code> or launch with <code>vulnflow serve --build-ui</code>.</p>
                <div style="margin-top:1.5rem;">
                    <a href="/docs" style="color:#38bdf8;margin-right:1rem;">API Documentation (Swagger)</a>
                    <a href="/api/runs" style="color:#38bdf8;">Remediation Runs JSON</a>
                </div>
            </body>
            </html>
            """

except ImportError:
    # Pure-Python ASGI 3 fallback when FastAPI is not installed in the environment
    from urllib.parse import parse_qs

    logger.info(
        "FastAPI not installed; running lightweight zero-dependency ASGI engine."
    )

    class PurePythonASGIApp:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> Any:
            if scope.get("type") != "http":
                return

            method = scope.get("method", "GET").upper()
            path = scope.get("path", "/")
            query_string = scope.get("query_string", b"").decode("utf-8")
            params = parse_qs(query_string)

            # Preflight CORS
            if method == "OPTIONS":
                await self._send_response(send, 200, b"")
                return

            try:
                if path == "/health":
                    await self._send_json(
                        send, 200, {"status": "healthy", "service": "vulnflow-api"}
                    )
                elif path == "/api/runs" and method == "GET":
                    limit = int(params.get("limit", [10])[0])
                    page = int(params.get("page", [1])[0])
                    offset_raw = params.get("offset", [None])[0]
                    offset = int(offset_raw) if offset_raw is not None else None
                    await self._send_json(
                        send,
                        200,
                        list_runs_paginated(
                            page=page,
                            limit=limit,
                            offset=offset,
                            status=params.get("status", [None])[0],
                            repo=params.get("repo", [None])[0],
                            query=params.get("q", [None])[0],
                        ),
                        scope=scope,
                    )
                elif path == "/api/metrics" and method == "GET":
                    limit = int(params.get("limit", [500])[0])
                    await self._send_json(send, 200, get_metrics(limit=limit))
                elif path == "/api/metrics/executive-brief" and method == "POST":
                    body = await self._read_json(receive)
                    limit = int(body.get("limit", 500)) if isinstance(body.get("limit"), int) else 500
                    await self._send_json(
                        send,
                        200,
                        generate_executive_brief(
                            limit=limit,
                            force_refresh=bool(body.get("force_refresh", False)),
                            assumptions=body.get("assumptions") if isinstance(body.get("assumptions"), dict) else None,
                        ),
                    )
                elif path == "/api/metrics/ask" and method == "POST":
                    body = await self._read_json(receive)
                    limit = int(body.get("limit", 500)) if isinstance(body.get("limit"), int) else 500
                    await self._send_json(
                        send,
                        200,
                        ask_executive_copilot(
                            question=str(body.get("question", "")),
                            limit=limit,
                            assumptions=body.get("assumptions") if isinstance(body.get("assumptions"), dict) else None,
                        ),
                    )
                elif path.startswith("/api/runs/") and method == "GET":
                    parts = path.strip("/").split("/")
                    if len(parts) == 4:
                        _, _, run_id, subresource = parts
                        if subresource == "report":
                            report = get_run_report(run_id)
                            if report:
                                await self._send_json(
                                    send, 200, {"run_id": run_id, "report": report}, scope=scope
                                )
                            else:
                                await self._send_json(
                                    send, 404, {"detail": f"Report for run {run_id} not found"}, scope=scope
                                )
                        else:
                            section_data = get_run_section(
                                run_id,
                                subresource,
                                offset=int(params.get("offset", [0])[0]),
                                limit=int(params.get("limit", [10])[0]),
                                severity=params.get("severity", [None])[0],
                            )
                            if section_data is not None:
                                await self._send_json(send, 200, section_data, scope=scope)
                            else:
                                await self._send_json(
                                    send, 404, {"detail": f"Run section {subresource} for {run_id} not found"}, scope=scope
                                )
                    else:
                        run_id = parts[-1]
                        run = get_run(run_id)
                        if run:
                            await self._send_json(send, 200, run, scope=scope)
                        else:
                            await self._send_json(
                                send, 404, {"detail": f"Run {run_id} not found"}, scope=scope
                            )
                elif path == "/api/runs" and method == "POST":
                    headers = self._headers(scope)
                    if not mutation_authorized(headers):
                        await self._send_json(send, 401, {"error": "Unauthorized"})
                        return
                    raw = await self._read_body(receive)
                    result = enqueue_run(
                        validate_run_payload(json.loads(raw.decode("utf-8")))
                    )
                    await self._send_json(send, 202, result)
                elif path == "/api/webhooks" and method == "POST":
                    headers = self._headers(scope)
                    raw = await self._read_body(receive)
                    if not webhook_signature_valid(
                        raw, headers.get("x-vulnflow-signature")
                    ):
                        await self._send_json(send, 401, {"error": "Invalid signature"})
                        return
                    result = enqueue_run(
                        validate_run_payload(json.loads(raw.decode("utf-8")))
                    )
                    await self._send_json(send, 202, result)
                elif path == "/api/auth/session" and method == "GET":
                    await self._send_auth_response(send, scope, handle_auth_session(self._headers(scope)))
                elif path == "/api/auth/login" and method == "GET":
                    await self._send_auth_response(
                        send,
                        scope,
                        handle_auth_login(
                            next_path=params.get("next", ["/#/approval"])[0],
                            provider=params.get("provider", [""])[0] or None,
                            headers=self._headers(scope),
                        ),
                    )
                elif path == "/api/auth/callback" and method == "GET":
                    await self._send_auth_response(
                        send,
                        scope,
                        handle_auth_callback(
                            code=params.get("code", [""])[0],
                            state=params.get("state", [""])[0],
                            error=params.get("error", [""])[0],
                            headers=self._headers(scope),
                        ),
                    )
                elif path == "/api/auth/logout" and method == "POST":
                    await self._send_auth_response(send, scope, handle_auth_logout(self._headers(scope)))
                elif path == "/api/auth/otp/send" and method == "POST":
                    raw = await self._read_body(receive)
                    await self._send_auth_response(send, scope, handle_auth_otp_send(raw, self._headers(scope)))
                elif path == "/api/auth/otp/verify" and method == "POST":
                    raw = await self._read_body(receive)
                    await self._send_auth_response(send, scope, handle_auth_otp_verify(raw, self._headers(scope)))
                elif path == "/api/approvals/summary" and method == "GET":
                    repo_arg = params.get("repo", [""])[0]
                    summary = get_approval_summary(
                        repo_path=validate_approval_repo_target(repo_arg) if repo_arg else None
                    )
                    await self._send_json(send, 200, summary, scope=scope)
                elif path == "/api/approvals" and method == "GET":
                    repo_arg = params.get("repo", [""])[0]
                    approvals = get_approval_queue(
                        repo_path=validate_approval_repo_target(repo_arg) if repo_arg else None
                    )
                    await self._send_json(send, 200, approvals, scope=scope)
                elif path == "/api/approvals/email-action" and method == "GET":
                    token = params.get("token", [""])[0]
                    status_code, html_body = render_email_action_confirmation_html(
                        token, headers=self._headers(scope)
                    )
                    await self._send_response(
                        send, status_code, html_body.encode("utf-8"), "text/html; charset=utf-8", scope=scope
                    )
                elif path.startswith("/api/approvals/") and method == "GET":
                    plan_id = path.strip("/").split("/")[-1]
                    repo_arg = params.get("repo", [""])[0]
                    detail = get_approval_detail(
                        plan_id,
                        repo_path=validate_approval_repo_target(repo_arg) if repo_arg else None,
                    )
                    if detail is None:
                        await self._send_json(send, 404, {"detail": f"Approval {plan_id} not found"}, scope=scope)
                    else:
                        await self._send_json(send, 200, detail, scope=scope)
                elif path == "/api/events/config" and method == "GET":
                    await self._send_json(send, 200, get_events_config(), scope=scope)
                elif path == "/api/events/stream" and method == "GET":
                    req_headers = self._headers(scope)
                    last_id = parse_last_event_id(
                        req_headers.get("last-event-id") or params.get("lastEventId", [None])[0]
                    )
                    await self._send_sse_stream(send, scope, last_event_id=last_id)
                elif path == "/api/approvals/email-action" and method == "POST":
                    headers = self._headers(scope)
                    raw = await self._read_body(receive)
                    ctype = headers.get("content-type", "").lower()
                    if "application/json" in ctype:
                        body = json.loads(raw.decode("utf-8") or "{}")
                        token = str(body.get("token", ""))
                        decision = body.get("decision")
                        selected = body.get("plan_ids") or body.get("selected_plan_ids")
                        reason = body.get("reason")
                    else:
                        form = parse_qs(raw.decode("utf-8", errors="replace"))
                        token = form.get("token", [""])[0]
                        decision = form.get("decision", [None])[0]
                        selected = form.get("plan_id") or None
                        reason = form.get("reason", [None])[0]
                    status_code, data, html_body = execute_email_action(
                        token=token,
                        decision=decision,
                        selected_plan_ids=list(selected) if selected else None,
                        reason=reason,
                        headers=headers,
                    )
                    if "application/json" in headers.get("accept", "").lower() or "application/json" in ctype:
                        await self._send_json(send, status_code, data, scope=scope)
                    else:
                        await self._send_response(
                            send, status_code, html_body.encode("utf-8"), "text/html; charset=utf-8", scope=scope
                        )
                elif path.startswith("/api/approvals/") and method == "POST":
                    headers = self._headers(scope)
                    plan_id = path.split("/")[-1]
                    body = await self._read_json(receive)
                    try:
                        request_model = ApprovalDecisionRequest.model_validate(body)
                    except ValidationError as exc:
                        await self._send_json(send, 422, {"detail": exc.errors()}, scope=scope)
                        return
                    repo_target = validate_approval_repo_target(request_model.repo_path)
                    auth_status, effective_reviewer, auth_err = authorize_api_approval_actor(
                        headers=headers,
                        reviewer_group=request_model.reviewer_group,
                        repo_path=repo_target,
                        requested_reviewer=request_model.reviewer,
                        api_token_authorized=mutation_authorized(headers),
                    )
                    if auth_status != 200:
                        await self._send_json(send, auth_status, {"error": auth_err}, scope=scope)
                        return
                    decision = submit_approval(
                        plan_id=plan_id,
                        approved=request_model.approved,
                        reviewer=effective_reviewer,
                        reviewer_group=request_model.reviewer_group,
                        reason=request_model.reason,
                        repo_path=repo_target,
                        resume=request_model.resume,
                    )
                    await self._send_json(send, 200, decision, scope=scope)
                elif path == "/api/graph" and method == "GET":
                    pkg = params.get("package", ["npm:lodash"])[0]
                    repo = params.get("repo", ["workspace"])[0]
                    if repo != "workspace":
                        repo = validate_repo_path(repo)
                    await self._send_json(
                        send, 200, get_graph_data(package=pkg, repo=repo)
                    )
                elif not path.startswith("/api/"):
                    _UI_DIST = _REPO_ROOT / "ui" / "dist"
                    if _UI_DIST.exists():
                        import mimetypes

                        rel_path = path.lstrip("/")
                        target_file = (
                            _UI_DIST / rel_path if rel_path else _UI_DIST / "index.html"
                        )
                        target_file = target_file.resolve()
                        if not target_file.is_relative_to(_UI_DIST.resolve()):
                            await self._send_json(send, 404, {"error": "Not found"})
                            return
                        if not target_file.is_file():
                            target_file = _UI_DIST / "index.html"

                        if target_file.is_file():
                            guessed_type, _ = mimetypes.guess_type(str(target_file))
                            content_type = guessed_type or "application/octet-stream"
                            if target_file.suffix == ".html":
                                content_type = "text/html; charset=utf-8"
                            content_bytes = target_file.read_bytes()
                            await self._send_response(
                                send, 200, content_bytes, content_type
                            )
                            return
                    await self._send_json(
                        send, 404, {"error": "Not found", "path": path}
                    )
                else:
                    await self._send_json(
                        send, 404, {"error": "Not found", "path": path}
                    )
            except RunQueueFull as exc:
                await self._send_json(send, 503, {"error": str(exc)})
            except RequestBodyTooLarge as exc:
                await self._send_json(send, 413, {"error": str(exc)})
            except (ApiSecurityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                await self._send_json(send, 422, {"error": str(exc)})
            except Exception as exc:
                logger.exception("Error processing request: %s", exc)
                await self._send_json(send, 500, {"error": str(exc)})

        async def _read_json(self, receive: Any) -> dict[str, Any]:
            body = await self._read_body(receive)
            return json.loads(body.decode("utf-8")) if body else {}

        async def _read_body(self, receive: Any) -> bytes:
            body = bytearray()
            more_body = True
            while more_body:
                message = await receive()
                if message.get("type") == "http.disconnect":
                    raise ApiSecurityError("Request disconnected")
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > MAX_REQUEST_BYTES:
                    raise RequestBodyTooLarge("Payload is too large")
                body.extend(chunk)
                more_body = message.get("more_body", False)
            return bytes(body)

        @staticmethod
        def _headers(scope: Any) -> dict[str, str]:
            return {
                key.decode("latin-1").lower(): value.decode("latin-1")
                for key, value in scope.get("headers", [])
            }

        async def _send_auth_response(
            self, send: Any, scope: Any, auth_resp: AuthHttpResponse
        ) -> None:
            await self._send_response(
                send,
                auth_resp.status_code,
                auth_resp.body,
                auth_resp.content_type,
                extra_headers=auth_resp.headers,
                scope=scope,
            )

        async def _send_json(
            self, send: Any, status: int, data: Any, scope: Any = None
        ) -> None:
            if isinstance(data, BaseModel):
                data = data.model_dump(mode="json", by_alias=True, exclude_none=True)
            raw = json.dumps(data, default=str).encode("utf-8")
            await self._send_response(send, status, raw, "application/json", scope=scope)

        async def _send_sse_stream(
            self, send: Any, scope: Any, *, last_event_id: int | None = None
        ) -> None:
            headers = [
                (b"content-type", b"text/event-stream; charset=utf-8"),
                (b"cache-control", b"no-cache, no-transform"),
                (b"connection", b"keep-alive"),
                (b"x-accel-buffering", b"no"),
            ]
            origins = configured_cors_origins()
            req_origin = self._headers(scope).get("origin", "") if scope else ""
            if req_origin and req_origin in origins:
                headers.append((b"access-control-allow-origin", req_origin.encode("utf-8")))
                headers.append((b"access-control-allow-credentials", b"true"))
                headers.append((b"vary", b"Origin"))
            await send({"type": "http.response.start", "status": 200, "headers": headers})
            async for chunk in async_iter_sse_events(last_event_id=last_event_id):
                await send({"type": "http.response.body", "body": chunk, "more_body": True})

        async def _send_response(
            self,
            send: Any,
            status: int,
            body: bytes,
            content_type: str = "text/plain",
            extra_headers: list[tuple[str, str]] | None = None,
            scope: Any = None,
        ) -> None:
            headers = [
                (b"content-type", content_type.encode("utf-8")),
                (b"content-length", str(len(body)).encode("utf-8")),
                (b"access-control-allow-methods", b"GET, POST, OPTIONS"),
                (
                    b"access-control-allow-headers",
                    b"Content-Type, Authorization, X-VulnFlow-Signature, Last-Event-ID",
                ),
            ]
            origins = configured_cors_origins()
            req_origin = self._headers(scope).get("origin", "") if scope else ""
            if req_origin and req_origin in origins:
                headers.append((b"access-control-allow-origin", req_origin.encode("utf-8")))
                headers.append((b"access-control-allow-credentials", b"true"))
                headers.append((b"vary", b"Origin"))
            elif origins:
                headers.append((b"access-control-allow-origin", origins[0].encode("utf-8")))
            for hdr_name, hdr_val in extra_headers or []:
                headers.append((hdr_name.lower().encode("latin-1"), hdr_val.encode("latin-1")))
            await send(
                {"type": "http.response.start", "status": status, "headers": headers}
            )
            await send({"type": "http.response.body", "body": body})

    app = PurePythonASGIApp()  # type: ignore[assignment]
