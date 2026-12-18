"""
tests/unit/test_langsmith_observability.py
Validates nested LangSmith spans (workflow -> node -> llm/tool), feedback scoring,
secret redaction across LLM telemetry, and trace_url propagation in /api/runs/{run_id}/overview.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

from api.routes.runs import get_run, get_run_section
from vulnflow.contracts.state import VulnFlowState
from vulnflow.llm.base import LLMClient, LLMMessage, LLMResponse, LLMUsage
from vulnflow.llm.factory import GuardedRecorderClient
from vulnflow.llm.guard import RedactionGuard
from vulnflow.observability.langsmith_tracer import LangSmithTracer, langsmith_tracer
from vulnflow.orchestrator.graph import VulnFlowWorkflow


class _DummyInnerClient(LLMClient):
    def get_provider_name(self) -> str:
        return "nvidia"

    def complete(
        self,
        messages: list[LLMMessage | dict[str, str]],
        model: str | None = None,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        return LLMResponse(
            content='{"summary": "Upgrade package cleanly"}',
            model=model or self.default_model,
            provider="nvidia",
            usage=LLMUsage(prompt_tokens=42, completion_tokens=18, total_tokens=60, cost_estimate_usd=0.0012),
            finish_reason="stop",
            latency_ms=125.5,
        )


def test_guarded_client_emits_nested_llm_span_with_redaction() -> None:
    ls = LangSmithTracer()
    ls.enabled = True
    ls.api_key = "test-ls-key"
    ls.project = "vulnflow-test"

    secret_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
    with patch("vulnflow.llm.factory.langsmith_tracer", ls):
        root_uuid = ls.start_workflow_run("RUN-ls-nested-1", inputs={"mode": "pr"})
        node_handle = ls.start_node_span("RUN-ls-nested-1", "plan", inputs={"packages": 2})
        assert node_handle is not None
        node_uuid = node_handle["uuid"]

        client = GuardedRecorderClient(
            inner_client=_DummyInnerClient(default_model="deepseek-ai/deepseek-v3.2"),
            guard=RedactionGuard(),
            role="planner",
        )
        client.complete(
            [{"role": "user", "content": f"Analyze token {secret_token} for npm:axios"}]
        )
        ls.end_node_span(node_handle, outputs={"plans": 1})
        ls.end_workflow_run("RUN-ls-nested-1", outputs={"terminal_status": "completed"})

    queued = []
    while not ls._queue.empty():
        queued.append(ls._queue.get_nowait())

    llm_posts = [
        payload
        for method, url, payload in queued
        if method == "POST" and url.endswith("/runs") and payload.get("run_type") == "llm"
    ]
    assert len(llm_posts) == 1
    llm_span = llm_posts[0]
    assert llm_span["parent_run_id"] == node_uuid
    assert llm_span["trace_id"] == root_uuid
    assert llm_span["name"] == "llm.nvidia.planner"
    assert llm_span["extra"]["metadata"]["role"] == "planner"
    assert llm_span["extra"]["metadata"]["ls_model_name"] == "deepseek-ai/deepseek-v3.2"
    assert llm_span["outputs"]["llm_output"]["token_usage"]["total_tokens"] == 60
    assert secret_token not in json.dumps(queued)


def test_workflow_finish_trace_posts_feedback_scores() -> None:
    ls = LangSmithTracer()
    ls.enabled = True
    ls.api_key = "test-ls-key"
    ls.project = "vulnflow-test"

    state = VulnFlowState(
        run_id="RUN-feedback-1",
        repo_path=".",
        mode="pr",
        ecosystem="npm",
        terminal_status="failed_verification",
        exit_code=30,
        verification_results=[{"branch": "vulnflow/fix-npm-express", "verified": False}],
        test_results=[{"branch": "vulnflow/fix-npm-express", "passed": True}],
    )
    wf = VulnFlowWorkflow()
    with patch("vulnflow.orchestrator.graph.langsmith_tracer", ls):
        root_uuid = ls.start_workflow_run(state.run_id, inputs={"mode": "pr"})
        wf._finish_workflow_trace(
            state,
            outputs={"terminal_status": state.terminal_status, "exit_code": state.exit_code},
            status=state.terminal_status,
        )

    queued = []
    while not ls._queue.empty():
        queued.append(ls._queue.get_nowait())

    feedback_items = [
        payload
        for method, url, payload in queued
        if method == "POST" and url.endswith("/feedback")
    ]
    by_key = {item["key"]: item for item in feedback_items}
    assert set(by_key) == {"workflow_success", "verified", "tests_passed"}
    assert by_key["workflow_success"]["run_id"] == root_uuid
    assert by_key["workflow_success"]["score"] == 0.0
    assert by_key["verified"]["score"] == 0.0
    assert by_key["tests_passed"]["score"] == 1.0


def test_runs_overview_and_detail_expose_langsmith_trace_url() -> None:
    saved_run = {
        "run_id": "RUN-trace-ui-1",
        "repo_path": "/tmp/demo-repo",
        "terminal_status": "completed",
        "exit_code": 0,
        "findings_count": 1,
        "plans_count": 1,
        "prs_count": 1,
        "evidence_snapshot": {
            "run_id": "RUN-trace-ui-1",
            "scanner": "trivy",
            "audit_events": [
                {
                    "event_type": "LANGSMITH_TRACE_LINKED",
                    "payload": {
                        "project": "vulnflow-prod",
                        "trace_url": "https://smith.langchain.com/projects/p/vulnflow-prod?search=RUN-trace-ui-1",
                    },
                }
            ],
        },
    }

    with (
        patch("api.routes.runs.default_run_store.get_run", return_value=saved_run),
        patch(
            "api.routes.runs.default_run_store.get_run_section",
            return_value={
                "run_id": "RUN-trace-ui-1",
                "terminal_status": "completed",
                "trace_url": "https://smith.langchain.com/projects/p/vulnflow-prod?search=RUN-trace-ui-1",
            },
        ),
        patch.object(langsmith_tracer, "is_enabled", return_value=False),
    ):
        detail = get_run("RUN-trace-ui-1")
        overview = get_run_section("RUN-trace-ui-1", "overview")

    assert detail is not None
    assert overview is not None
    assert detail["trace_url"] == "https://smith.langchain.com/projects/p/vulnflow-prod?search=RUN-trace-ui-1"
    assert overview["trace_url"] == "https://smith.langchain.com/projects/p/vulnflow-prod?search=RUN-trace-ui-1"
