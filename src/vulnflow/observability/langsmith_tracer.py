"""
src/vulnflow/observability/langsmith_tracer.py
LangSmith distributed tracing and observability integration for VulnFlow.
Enables end-to-end trace collection, nested node/tool/LLM spans, and automated feedback telemetry.
Resilient design: zero-dependency background HTTP dispatcher with optional SDK client awareness.
"""

from __future__ import annotations

import atexit
import contextvars
import datetime
import json
import logging
import os
import queue
import threading
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List, Optional

# Ensure .env is loaded before inspecting environment variables
from vulnflow.core import dotenv
from vulnflow.core.redaction import redact_secrets, redact_structure

logger = logging.getLogger("vulnflow.observability.langsmith")

_span_stack_var: contextvars.ContextVar[tuple[tuple[str, str], ...]] = (
    contextvars.ContextVar("vulnflow_langsmith_span_stack", default=())
)


def _workflow_trace_uuid(run_id: str) -> str:
    """Derive deterministic UUIDv5 matching LangSmith root run IDs for workflow runs."""
    try:
        return str(uuid.UUID(run_id))
    except (ValueError, TypeError):
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"vulnflow.run.{run_id}"))


class LangSmithTracer:
    """Manages LangSmith session telemetry, runs, nested spans, and feedback scores."""

    def __init__(self) -> None:
        self.api_key: Optional[str] = None
        self.project: str = "vulnflow"
        self.endpoint: str = "https://api.smith.langchain.com"
        self.enabled: bool = False
        self._sdk_client: Any = None
        self._queue: queue.Queue = queue.Queue(maxsize=2000)
        self._worker_thread: Optional[threading.Thread] = None
        self._shutdown_flag: bool = False
        self._active_runs: Dict[str, Dict[str, Any]] = {}
        self.init_from_env()

    def init_from_env(self) -> bool:
        """Initialize LangSmith credentials from standard environment variables."""
        dotenv.load_dotenv()

        raw_key = (
            os.getenv("LANGSMITH_API_KEY")
            or os.getenv("LANGCHAIN_API_KEY")
            or os.getenv("VULNFLOW_LANGSMITH_API_KEY")
        )
        self.api_key = raw_key.strip().strip("'\"") if raw_key else None

        raw_proj = (
            os.getenv("LANGCHAIN_PROJECT")
            or os.getenv("LANGSMITH_PROJECT")
            or os.getenv("VULNFLOW_LANGSMITH_PROJECT")
            or "vulnflow"
        )
        self.project = raw_proj.strip().strip("'\"")

        self.endpoint = (
            os.getenv("LANGCHAIN_ENDPOINT")
            or os.getenv("LANGSMITH_ENDPOINT")
            or "https://api.smith.langchain.com"
        ).rstrip("/")

        # Tracing is active if an API key is present and not explicitly disabled
        explicit_flag = os.getenv("LANGCHAIN_TRACING_V2", "").lower()
        if self.api_key and explicit_flag != "false":
            self.enabled = True
            os.environ["LANGCHAIN_TRACING_V2"] = "true"
            os.environ["LANGCHAIN_API_KEY"] = self.api_key
            os.environ["LANGSMITH_API_KEY"] = self.api_key
            os.environ["LANGCHAIN_PROJECT"] = self.project
            os.environ["LANGCHAIN_ENDPOINT"] = self.endpoint

            self._try_init_sdk()
            self._start_worker()
            self._ensure_project_exists()
            logger.info("LangSmith tracing enabled for project '%s'", self.project)
            return True
        if explicit_flag == "true":
            self.enabled = True
            self._start_worker()
            return True

        self.enabled = False
        return False

    def _ensure_project_exists(self) -> None:
        """Proactively create the project session in LangSmith so it appears in the Web UI."""
        if not self.api_key:
            return
        self._enqueue(
            "POST",
            f"{self.endpoint}/sessions",
            {
                "name": self.project,
                "description": "VulnFlow Autonomous Security Remediation Platform",
            },
        )

    def _try_init_sdk(self) -> None:
        """Attempt to initialize official langsmith Client if installed."""
        try:
            import langsmith  # type: ignore

            self._sdk_client = langsmith.Client(
                api_key=self.api_key,
                api_url=self.endpoint,
            )
            logger.debug(
                "Initialized official langsmith SDK client v%s",
                getattr(langsmith, "__version__", ""),
            )
        except Exception:
            self._sdk_client = None

    def _start_worker(self) -> None:
        """Start asynchronous background worker to send spans without adding latency."""
        if self._worker_thread is None or not self._worker_thread.is_alive():
            self._shutdown_flag = False
            self._worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
            self._worker_thread.start()
            atexit.register(self.flush)

    def _enqueue(self, method: str, url: str, payload: Dict[str, Any]) -> None:
        """Push one trace HTTP operation without blocking execution if queue fills."""
        try:
            self._queue.put_nowait((method, url, payload))
        except queue.Full:
            logger.debug("LangSmith trace queue full; dropping %s %s", method, url)

    def _worker_loop(self) -> None:
        """Worker thread processing outbound LangSmith trace payloads."""
        while not self._shutdown_flag or not self._queue.empty():
            try:
                item = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue

            try:
                method, url, payload = item
                self._http_request(url, payload, method=method)
            except Exception as exc:
                logger.debug("Failed to dispatch trace to LangSmith: %s", exc)
            finally:
                self._queue.task_done()

    def _http_request(
        self, url: str, data: Dict[str, Any], method: str = "POST"
    ) -> Optional[Dict[str, Any]]:
        """Send JSON payload to LangSmith HTTP API with specified HTTP method."""
        if not self.api_key:
            return None
        body = json.dumps(data, default=str).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "x-api-key": self.api_key,
                "Content-Type": "application/json",
                "User-Agent": "VulnFlow-LangSmith-Adapter/1.1",
            },
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                resp_bytes = resp.read()
                return json.loads(resp_bytes.decode("utf-8")) if resp_bytes else {}
        except urllib.error.HTTPError as err:
            if err.code != 409:
                try:
                    err_body = err.read().decode("utf-8")
                    logger.debug(
                        "LangSmith HTTP %d: %s - %s", err.code, err.reason, err_body
                    )
                except Exception:
                    logger.debug(
                        "LangSmith HTTP %d: %s (url: %s)", err.code, err.reason, url
                    )
        except Exception as exc:
            logger.debug("LangSmith dispatch notice: %s", exc)
        return None

    def is_enabled(self) -> bool:
        """Return True if LangSmith tracing is currently active."""
        return self.enabled and bool(self.api_key)

    def get_run_url(self, run_id: str, *, project: Optional[str] = None) -> Optional[str]:
        """Construct the web URL for viewing the run trace in LangSmith dashboard."""
        if project:
            return f"https://smith.langchain.com/projects/p/{project}?search={run_id}"
        if not self.is_enabled():
            return None
        return f"https://smith.langchain.com/projects/p/{self.project}?search={run_id}"

    def _current_parent(
        self, workflow_run_id: Optional[str] = None
    ) -> tuple[Optional[str], Optional[str]]:
        """Return active (parent_span_uuid, root_trace_uuid) from context stack."""
        stack = _span_stack_var.get()
        if stack:
            return stack[-1]
        if workflow_run_id and workflow_run_id in self._active_runs:
            root_uuid = self._active_runs[workflow_run_id]["uuid"]
            return root_uuid, root_uuid
        return None, None

    def start_workflow_run(
        self,
        run_id: str,
        name: str = "vulnflow.workflow",
        inputs: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Record the start of a root workflow run and push it as active parent."""
        if not self.is_enabled():
            return run_id

        trace_uuid = _workflow_trace_uuid(run_id)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        run_data = {
            "id": trace_uuid,
            "trace_id": trace_uuid,
            "name": name,
            "run_type": "chain",
            "start_time": now_iso,
            "inputs": redact_structure(inputs or {}),
            "tags": list(tags or []) + ["vulnflow", "autonomous-remediation"],
            "extra": {
                "metadata": redact_structure(
                    {
                        "vulnflow_run_id": run_id,
                        **(metadata or {}),
                    }
                ),
                "project_name": self.project,
            },
            "session_name": self.project,
        }

        prev_stack = _span_stack_var.get()
        token = _span_stack_var.set(prev_stack + ((trace_uuid, trace_uuid),))
        self._active_runs[run_id] = {
            "uuid": trace_uuid,
            "start_time": time.time(),
            "name": name,
            "token": token,
        }

        self._enqueue("POST", f"{self.endpoint}/runs", run_data)
        return trace_uuid

    def end_workflow_run(
        self,
        run_id: str,
        outputs: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
        status: str = "COMPLETED",
    ) -> None:
        """Record the completion of a root workflow run and unwind its context token."""
        if not self.is_enabled() or run_id not in self._active_runs:
            return

        run_info = self._active_runs.pop(run_id)
        token = run_info.get("token")
        if token is not None:
            try:
                _span_stack_var.reset(token)
            except ValueError:
                pass
        trace_uuid = run_info["uuid"]
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        safe_outputs = redact_structure(
            {
                "status": status,
                **(outputs or {}),
            }
        )
        safe_error = redact_secrets(error) if error else None

        patch_data = {
            "end_time": now_iso,
            "outputs": safe_outputs,
            "error": safe_error,
        }
        self._enqueue("PATCH", f"{self.endpoint}/runs/{trace_uuid}", patch_data)

    def start_node_span(
        self,
        workflow_run_id: str,
        node_name: str,
        inputs: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Open a child node span so nested LLM/tool spans parent cleanly under it."""
        if not self.is_enabled():
            return None

        parent_uuid, trace_uuid = self._current_parent(workflow_run_id)
        span_uuid = str(uuid.uuid4())
        effective_trace = trace_uuid or parent_uuid or span_uuid
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        span_data: Dict[str, Any] = {
            "id": span_uuid,
            "trace_id": effective_trace,
            "name": f"vulnflow.node.{node_name}",
            "run_type": "chain",
            "start_time": now_iso,
            "inputs": redact_structure(inputs or {}),
            "parent_run_id": parent_uuid,
            "tags": list(tags or []) + ["node", node_name],
            "extra": {
                "metadata": {"workflow_run_id": workflow_run_id, "node": node_name},
                "project_name": self.project,
            },
            "session_name": self.project,
        }
        prev_stack = _span_stack_var.get()
        token = _span_stack_var.set(prev_stack + ((span_uuid, effective_trace),))
        self._enqueue("POST", f"{self.endpoint}/runs", span_data)
        return {
            "uuid": span_uuid,
            "token": token,
            "start_monotonic": time.monotonic(),
            "workflow_run_id": workflow_run_id,
            "node_name": node_name,
        }

    def end_node_span(
        self,
        handle: Optional[Dict[str, Any]],
        outputs: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
    ) -> None:
        """Close an open node span with final outputs, duration, and any error."""
        if not handle or not self.is_enabled():
            return

        token = handle.get("token")
        if token is not None:
            try:
                _span_stack_var.reset(token)
            except ValueError:
                pass

        duration_ms = round(
            (time.monotonic() - float(handle["start_monotonic"])) * 1000.0, 2
        )
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        patch_data = {
            "end_time": now_iso,
            "outputs": redact_structure(outputs or {}),
            "error": redact_secrets(error) if error else None,
            "extra": {
                "metadata": {
                    "workflow_run_id": handle.get("workflow_run_id"),
                    "node": handle.get("node_name"),
                    "duration_ms": duration_ms,
                }
            },
        }
        self._enqueue("PATCH", f"{self.endpoint}/runs/{handle['uuid']}", patch_data)

    def start_standalone_run(
        self,
        name: str,
        *,
        run_type: str = "chain",
        inputs: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Start an interactive trace span (e.g., Copilot Q&A) outside workflow.execute."""
        if not self.is_enabled():
            return None
        span_uuid = str(uuid.uuid4())
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        run_data = {
            "id": span_uuid,
            "trace_id": span_uuid,
            "name": name,
            "run_type": run_type,
            "start_time": now_iso,
            "inputs": redact_structure(inputs or {}),
            "tags": list(tags or []) + ["vulnflow"],
            "extra": {
                "metadata": redact_structure(metadata or {}),
                "project_name": self.project,
            },
            "session_name": self.project,
        }
        prev_stack = _span_stack_var.get()
        token = _span_stack_var.set(prev_stack + ((span_uuid, span_uuid),))
        self._enqueue("POST", f"{self.endpoint}/runs", run_data)
        return {
            "uuid": span_uuid,
            "token": token,
            "start_monotonic": time.monotonic(),
        }

    def end_standalone_run(
        self,
        handle: Optional[Dict[str, Any]],
        outputs: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
    ) -> None:
        """Close an interactive trace span started via start_standalone_run."""
        if not handle or not self.is_enabled():
            return
        token = handle.get("token")
        if token is not None:
            try:
                _span_stack_var.reset(token)
            except ValueError:
                pass
        duration_ms = round(
            (time.monotonic() - float(handle["start_monotonic"])) * 1000.0, 2
        )
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self._enqueue(
            "PATCH",
            f"{self.endpoint}/runs/{handle['uuid']}",
            {
                "end_time": now_iso,
                "outputs": redact_structure(outputs or {}),
                "error": redact_secrets(error) if error else None,
                "extra": {"metadata": {"duration_ms": duration_ms}},
            },
        )

    def record_node_span(
        self,
        workflow_run_id: str,
        node_name: str,
        inputs: Optional[Dict[str, Any]] = None,
        outputs: Optional[Dict[str, Any]] = None,
        duration_ms: float = 0.0,
        error: Optional[str] = None,
        tags: Optional[List[str]] = None,
    ) -> None:
        """Record a completed orchestrator node execution as a child span."""
        if not self.is_enabled():
            return

        parent_uuid, trace_uuid = self._current_parent(workflow_run_id)
        span_uuid = str(uuid.uuid4())
        effective_trace = trace_uuid or parent_uuid or span_uuid

        end_dt = datetime.datetime.now(datetime.timezone.utc)
        start_dt = end_dt - datetime.timedelta(milliseconds=max(1.0, duration_ms))

        span_data = {
            "id": span_uuid,
            "trace_id": effective_trace,
            "name": f"vulnflow.node.{node_name}",
            "run_type": "tool",
            "start_time": start_dt.isoformat(),
            "end_time": end_dt.isoformat(),
            "inputs": redact_structure(inputs or {}),
            "outputs": redact_structure(outputs or {}),
            "error": redact_secrets(error) if error else None,
            "parent_run_id": parent_uuid,
            "tags": list(tags or []) + ["node", node_name],
            "extra": {
                "metadata": {
                    "workflow_run_id": workflow_run_id,
                    "duration_ms": duration_ms,
                },
                "project_name": self.project,
            },
            "session_name": self.project,
        }

        self._enqueue("POST", f"{self.endpoint}/runs", span_data)

    def record_llm_span(
        self,
        *,
        provider: str,
        model: str,
        role: str = "default",
        messages: List[Dict[str, Any]],
        response_content: str = "",
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        latency_ms: float = 0.0,
        cost_usd: float = 0.0,
        temperature: float = 0.0,
        max_tokens: Optional[int] = None,
        finish_reason: Optional[str] = None,
        cached: bool = False,
        fallback_from: Optional[str] = None,
        error: Optional[str] = None,
    ) -> None:
        """Record an LLM completion as a nested run_type='llm' child span in LangSmith."""
        if not self.is_enabled():
            return

        parent_uuid, trace_uuid = self._current_parent()
        span_uuid = str(uuid.uuid4())
        effective_trace = trace_uuid or parent_uuid or span_uuid

        end_dt = datetime.datetime.now(datetime.timezone.utc)
        start_dt = end_dt - datetime.timedelta(milliseconds=max(1.0, latency_ms))
        total_tokens = int(prompt_tokens) + int(completion_tokens)

        safe_messages = redact_structure(messages)
        safe_content = redact_secrets(response_content) if response_content else ""
        safe_error = redact_secrets(error) if error else None

        outputs: Dict[str, Any] = {}
        if not safe_error or safe_content:
            outputs = {
                "generations": [
                    [
                        {
                            "text": safe_content,
                            "message": {
                                "role": "assistant",
                                "content": safe_content,
                                "usage_metadata": {
                                    "input_tokens": int(prompt_tokens),
                                    "output_tokens": int(completion_tokens),
                                    "total_tokens": total_tokens,
                                },
                            },
                        }
                    ]
                ],
                "llm_output": {
                    "model_name": model,
                    "finish_reason": finish_reason,
                    "token_usage": {
                        "prompt_tokens": int(prompt_tokens),
                        "completion_tokens": int(completion_tokens),
                        "total_tokens": total_tokens,
                    },
                },
            }

        metadata: Dict[str, Any] = {
            "ls_provider": provider,
            "ls_model_name": model,
            "role": role,
            "latency_ms": round(float(latency_ms), 2),
            "cost_usd": round(float(cost_usd), 6),
            "cached": cached,
        }
        if fallback_from:
            metadata["fallback_from"] = fallback_from

        span_data: Dict[str, Any] = {
            "id": span_uuid,
            "trace_id": effective_trace,
            "name": f"llm.{provider}.{role}",
            "run_type": "llm",
            "start_time": start_dt.isoformat(),
            "end_time": end_dt.isoformat(),
            "inputs": {"messages": safe_messages},
            "outputs": outputs,
            "error": safe_error,
            "tags": ["llm", provider, f"role:{role}"],
            "extra": {
                "metadata": metadata,
                "invocation_params": {
                    "model": model,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                },
                "project_name": self.project,
            },
            "session_name": self.project,
        }
        if parent_uuid:
            span_data["parent_run_id"] = parent_uuid

        self._enqueue("POST", f"{self.endpoint}/runs", span_data)

    def record_tool_span(
        self,
        tool_name: str,
        *,
        inputs: Optional[Dict[str, Any]] = None,
        outputs: Optional[Dict[str, Any]] = None,
        duration_ms: float = 0.0,
        error: Optional[str] = None,
    ) -> None:
        """Forward an MCP/sandbox tool call when running inside an active LangSmith trace."""
        if not self.is_enabled():
            return

        parent_uuid, trace_uuid = self._current_parent()
        if not parent_uuid:
            return

        span_uuid = str(uuid.uuid4())
        end_dt = datetime.datetime.now(datetime.timezone.utc)
        start_dt = end_dt - datetime.timedelta(milliseconds=max(1.0, duration_ms))

        span_data = {
            "id": span_uuid,
            "trace_id": trace_uuid or parent_uuid,
            "name": f"mcp.tool.{tool_name}",
            "run_type": "tool",
            "start_time": start_dt.isoformat(),
            "end_time": end_dt.isoformat(),
            "inputs": redact_structure(inputs or {}),
            "outputs": redact_structure(outputs or {}),
            "error": redact_secrets(error) if error else None,
            "parent_run_id": parent_uuid,
            "tags": ["mcp", tool_name],
            "extra": {
                "metadata": {"duration_ms": duration_ms},
                "project_name": self.project,
            },
            "session_name": self.project,
        }
        self._enqueue("POST", f"{self.endpoint}/runs", span_data)

    def record_feedback(
        self,
        run_id_or_uuid: str,
        *,
        key: str,
        score: Optional[float] = None,
        value: Any = None,
        comment: Optional[str] = None,
    ) -> None:
        """Attach an automated evaluation or verification feedback score to a LangSmith run."""
        if not self.is_enabled() or not run_id_or_uuid:
            return

        target_uuid = _workflow_trace_uuid(run_id_or_uuid)
        payload: Dict[str, Any] = {
            "run_id": target_uuid,
            "key": key,
        }
        if score is not None:
            payload["score"] = float(score)
        if value is not None:
            payload["value"] = redact_structure(value)
        if comment:
            payload["comment"] = redact_secrets(comment)

        self._enqueue("POST", f"{self.endpoint}/feedback", payload)

    def flush(self, timeout: float = 6.0) -> None:
        """Wait for pending trace items to be posted to LangSmith."""
        try:
            self._queue.join()
        except Exception:
            pass
        time.sleep(0.3)


# Global singleton instance
langsmith_tracer = LangSmithTracer()
