"""
src/vulnflow/orchestrator/graph.py
Constructs and compiles the LangGraph state machine workflow for VulnFlow.
"""

from __future__ import annotations

import copy
import logging
import time
from typing import Any, Callable, Dict, Optional

from vulnflow.config import settings
from vulnflow.contracts.state import VulnFlowState
from vulnflow.orchestrator.failure_taxonomy import failure_audit_payload
from vulnflow.orchestrator.nodes import (
    approve_node,
    dedupe_node,
    exception_node,
    fix_node,
    ingest_node,
    plan_node,
    policy_node,
    pr_node,
    rootcause_node,
    test_node,
    verify_node,
)
from vulnflow.orchestrator.reconcile import reconcile_node
from vulnflow.orchestrator.routing import (
    route_after_approve,
    route_after_plan,
    route_after_policy,
    route_after_reconcile,
    route_after_test,
    route_after_verify,
)
from vulnflow.observability.tracing import trace_span
from vulnflow.observability.langsmith_tracer import langsmith_tracer

logger = logging.getLogger("vulnflow.orchestrator.graph")


class VulnFlowWorkflow:
    """
    State machine workflow orchestrator executing the 10-node remediation sequence.
    Can be run as a standalone deterministic state machine or compiled into a LangGraph StateGraph.
    """

    def __init__(self, timeout_seconds: Optional[float] = None) -> None:
        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None
            else settings.observability.workflow_timeout_seconds
        )
        self.nodes: Dict[str, Callable[[VulnFlowState], VulnFlowState]] = {
            "ingest": ingest_node,
            "dedupe": dedupe_node,
            "rootcause": rootcause_node,
            "policy": policy_node,
            "plan": plan_node,
            "reconcile": reconcile_node,
            "approve": approve_node,
            "fix": fix_node,
            "test": test_node,
            "pr": pr_node,
            "verify": verify_node,
            "exception": exception_node,
        }

    def _finish_workflow_trace(
        self,
        state: VulnFlowState,
        outputs: Dict[str, Any],
        *,
        status: str,
        error: Optional[str] = None,
    ) -> None:
        """Close the workflow root trace and post automated verification/outcome feedback."""
        langsmith_tracer.end_workflow_run(
            state.run_id,
            outputs=outputs,
            error=error,
            status=status,
        )
        if not langsmith_tracer.is_enabled():
            return
        success_score = (
            1.0
            if state.exit_code == 0
            else (0.5 if state.terminal_status == "pending_approval" else 0.0)
        )
        langsmith_tracer.record_feedback(
            state.run_id,
            key="workflow_success",
            score=success_score,
            value=state.terminal_status,
            comment=f"exit_code={state.exit_code}",
        )
        if state.verification_results:
            all_verified = all(bool(r.get("verified")) for r in state.verification_results)
            langsmith_tracer.record_feedback(
                state.run_id,
                key="verified",
                score=1.0 if all_verified else 0.0,
                value=all_verified,
            )
        if state.test_results:
            all_tests_passed = all(bool(r.get("passed")) for r in state.test_results)
            langsmith_tracer.record_feedback(
                state.run_id,
                key="tests_passed",
                score=1.0 if all_tests_passed else 0.0,
                value=all_tests_passed,
            )

    def _run_node(
        self,
        node_name: str,
        st: VulnFlowState,
        deadline: Optional[float] = None,
    ) -> VulnFlowState:
        """Execute a node while enforcing workflow deadline and recording child span."""
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError(
                f"Workflow run {st.run_id} exceeded timeout of {self.timeout_seconds}s before '{node_name}'"
            )
        err_msg: Optional[str] = None
        out_state = st
        ls_handle = langsmith_tracer.start_node_span(
            workflow_run_id=st.run_id,
            node_name=node_name,
            inputs={"mode": st.mode, "status": st.terminal_status},
        )
        try:
            result = self.nodes[node_name](st)
            out_state = result
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError(
                    f"Workflow run {st.run_id} exceeded timeout of {self.timeout_seconds}s in '{node_name}'"
                )
            return result
        except Exception as exc:
            err_msg = str(exc)
            raise
        finally:
            langsmith_tracer.end_node_span(
                ls_handle,
                outputs={
                    "status": out_state.terminal_status,
                    "findings": len(out_state.findings),
                    "plans": len(out_state.plans),
                    "exit_code": out_state.exit_code,
                },
                error=err_msg,
            )

    def execute(self, state: VulnFlowState) -> VulnFlowState:
        """
        Execute the end-to-end workflow transitions following Section 6.5:
        ingest -> dedupe -> rootcause -> policy -> [plan | exception] -> approve -> fix -> test -> [pr | fix | exception] -> verify
        """
        with trace_span("workflow.execute", {"run_id": state.run_id}):
            logger.info("Starting VulnFlow run %s in '%s' mode", state.run_id, state.mode)

            # Start root trace in LangSmith
            langsmith_tracer.start_workflow_run(
                run_id=state.run_id,
                name="vulnflow.workflow",
                inputs={
                    "repo_path": state.repo_path,
                    "report_path": state.report_path,
                    "scanner": state.scanner,
                    "mode": state.mode,
                    "ecosystem": state.ecosystem,
                },
                tags=["vulnflow", state.mode, state.scanner],
                metadata={
                    "run_id": state.run_id,
                    "auto_approve": state.auto_approve,
                },
            )

            if langsmith_tracer.is_enabled():
                state.append_audit(
                    "LANGSMITH_TRACE_LINKED",
                    "orchestrator",
                    {
                        "project": langsmith_tracer.project,
                        "trace_url": langsmith_tracer.get_run_url(state.run_id),
                    },
                )

            state.append_audit(
                "RUN_STARTED",
                "orchestrator",
                {
                    "run_id": state.run_id,
                    "repo_path": state.repo_path,
                    "report_path": state.report_path,
                    "scanner": state.scanner,
                    "mode": state.mode,
                    "ecosystem": state.ecosystem,
                },
            )

            deadline = (
                time.monotonic() + self.timeout_seconds
                if self.timeout_seconds and self.timeout_seconds > 0
                else None
            )

            try:
                # If resuming a paused state at approval gate, resume directly from approve
                if state.terminal_status == "pending_approval" and state.plans:
                    logger.info("Resuming paused workflow run %s at approval gate", state.run_id)
                    state.terminal_status = "running"
                else:
                    # 1. Ingest
                    state = self._run_node("ingest", state, deadline=deadline)

                    # 2. Dedupe
                    state = self._run_node("dedupe", state, deadline=deadline)

                    # 3. Root cause
                    state = self._run_node("rootcause", state, deadline=deadline)

                    # 4. Policy check
                    state = self._run_node("policy", state, deadline=deadline)
                    if route_after_policy(state) == "exception":
                        state = self._run_node("exception", state, deadline=deadline)
                        self._finish_workflow_trace(
                            state,
                            outputs={"terminal_status": state.terminal_status, "exit_code": state.exit_code},
                            status=state.terminal_status,
                        )
                        return state

                    # 5. Plan & Reconcile
                    state = self._run_node("plan", state, deadline=deadline)
                    if route_after_plan(state) == "reconcile":
                        state = self._run_node("reconcile", state, deadline=deadline)
                    rec_route = route_after_reconcile(state)
                    if rec_route == "verify":  # Report-only mode
                        state = self._run_node("verify", state, deadline=deadline)
                        self._finish_workflow_trace(
                            state,
                            outputs={
                                "terminal_status": state.terminal_status,
                                "exit_code": state.exit_code,
                                "reconcile_outcome": state.reconcile_outcome,
                            },
                            status=state.terminal_status,
                        )
                        return state
                    if rec_route == "end":
                        state.append_audit(
                            "RUN_COMPLETED",
                            "orchestrator",
                            {
                                "run_id": state.run_id,
                                "terminal_status": state.terminal_status,
                                "exit_code": state.exit_code,
                                "reconcile_outcome": state.reconcile_outcome,
                                "reconcile_outcomes": state.reconcile_outcomes,
                                "findings_resolved": 0,
                                "prs_opened": 0,
                            },
                        )
                        self._finish_workflow_trace(
                            state,
                            outputs={
                                "terminal_status": state.terminal_status,
                                "exit_code": state.exit_code,
                                "reconcile_outcome": state.reconcile_outcome,
                            },
                            status=state.terminal_status,
                        )
                        return state

                # 6. Approve gate
                state = self._run_node("approve", state, deadline=deadline)
                approve_route = route_after_approve(state)
                if approve_route == "pause":
                    self._finish_workflow_trace(
                        state,
                        outputs={"terminal_status": state.terminal_status, "exit_code": state.exit_code},
                        status="PENDING_APPROVAL",
                    )
                    return state
                elif approve_route == "end":
                    if state.terminal_status == "completed":
                        state.append_audit(
                            "RUN_COMPLETED",
                            "orchestrator",
                            {
                                "run_id": state.run_id,
                                "terminal_status": state.terminal_status,
                                "exit_code": state.exit_code,
                                "reconcile_outcome": state.reconcile_outcome,
                                "reconcile_outcomes": state.reconcile_outcomes,
                                "findings_resolved": 0,
                                "prs_opened": len(state.pull_requests),
                            },
                        )
                    self._finish_workflow_trace(
                        state,
                        outputs={"terminal_status": state.terminal_status, "exit_code": state.exit_code},
                        status=state.terminal_status,
                    )
                    return state
                elif approve_route == "exception":
                    state = self._run_node("exception", state, deadline=deadline)
                    self._finish_workflow_trace(
                        state,
                        outputs={"terminal_status": state.terminal_status, "exit_code": state.exit_code},
                        status=state.terminal_status,
                    )
                    return state

                # 7. Fix, Test & Verify loop (retries on either test failure or verify CVE findings)
                while True:
                    state = self._run_node("fix", state, deadline=deadline)
                    state = self._run_node("test", state, deadline=deadline)
                    route = route_after_test(state)

                    if route == "fix":
                        logger.warning("Test failed; retrying fix iteration %d", state.retry_count)
                        continue
                    if route != "verify":  # route == "exception"
                        state = self._run_node("exception", state, deadline=deadline)
                        self._finish_workflow_trace(
                            state,
                            outputs={"terminal_status": state.terminal_status, "exit_code": state.exit_code},
                            status=state.terminal_status,
                        )
                        return state

                    # 8. Verification rescan must complete before any remote PR side effect.
                    state = self._run_node("verify", state, deadline=deadline)
                    verify_route = route_after_verify(state)
                    if verify_route == "fix":
                        logger.warning(
                            "Verification failed; retrying with alternative confirmed version (iteration %d)",
                            state.retry_count,
                        )
                        continue
                    # 9. Create PRs only for branches with verified evidence.
                    if verify_route == "pr":
                        state = self._run_node("pr", state, deadline=deadline)
                    break

                findings_resolved = len({
                    finding_id
                    for result in state.verification_results if result.get("verified")
                    for finding_id in result.get("resolved_finding_ids", [])
                })
                state.append_audit(
                    "RUN_COMPLETED",
                    "orchestrator",
                    {
                        "run_id": state.run_id,
                        "terminal_status": state.terminal_status,
                        "exit_code": state.exit_code,
                        "reconcile_outcome": state.reconcile_outcome,
                        "reconcile_outcomes": state.reconcile_outcomes,
                        "findings_resolved": findings_resolved,
                        "prs_opened": len(state.pull_requests),
                    },
                )

                logger.info("VulnFlow run %s completed with status: %s", state.run_id, state.terminal_status)
                self._finish_workflow_trace(
                    state,
                    outputs={
                        "terminal_status": state.terminal_status,
                        "exit_code": state.exit_code,
                        "findings_resolved": findings_resolved,
                        "prs_opened": len(state.pull_requests),
                    },
                    status=state.terminal_status,
                )
                return state

            except Exception as exc:
                logger.exception("VulnFlow run %s failed with unhandled exception: %s", state.run_id, exc)
                state.terminal_status = "error"
                state.exit_code = 1
                state.error = str(exc)
                state.blocking_reason = f"Execution failed: {exc}"

                self._finish_workflow_trace(
                    state,
                    outputs={"terminal_status": "error", "exit_code": 1},
                    error=str(exc),
                    status="ERROR",
                )

                # Clean up orphan branches and mark any partial PRs/tickets with clear terminal status (F33)
                from vulnflow.mcp_servers.git_server import git_server

                opened_branches = {
                    pr.get("branch")
                    for pr in state.pull_requests
                    if isinstance(pr, dict) and pr.get("branch") and pr.get("status") == "opened"
                }
                for pr in state.pull_requests:
                    if isinstance(pr, dict) and pr.get("status") != "opened":
                        pr["terminal_status"] = "aborted_on_error"
                if isinstance(state.exception_ticket, dict) and not state.exception_ticket.get("terminal_status"):
                    state.exception_ticket["terminal_status"] = "run_failed_with_ticket"

                cleaned_branches: list[str] = []
                for b in getattr(state, "created_branches", []):
                    if b not in opened_branches:
                        try:
                            res = git_server.git_cleanup_branch(b, state.repo_path)
                            if res.get("status") == "deleted":
                                cleaned_branches.append(b)
                        except Exception as c_err:
                            logger.warning("Could not delete orphan branch %s: %s", b, c_err)

                if cleaned_branches:
                    state.created_branches = [
                        b for b in state.created_branches if b not in cleaned_branches
                    ]
                    state.append_audit(
                        "ORPHAN_CLEANUP",
                        "orchestrator",
                        {
                            "cleaned_branches": cleaned_branches,
                            "partial_ticket_status": (
                                state.exception_ticket.get("terminal_status")
                                if isinstance(state.exception_ticket, dict)
                                else None
                            ),
                        },
                    )

                taxonomy = failure_audit_payload(error_message=str(exc), state=state)
                state.append_audit(
                    "RUN_FAILED",
                    "orchestrator",
                    {
                        "run_id": state.run_id,
                        "terminal_status": state.terminal_status,
                        "exit_code": state.exit_code,
                        "error": str(exc),
                        **taxonomy,
                    },
                )
                return state


def build_graph() -> Any:
    """Build and return LangGraph StateGraph instance if library is present, else VulnFlowWorkflow."""
    try:
        from langgraph.graph import END, StateGraph

        workflow = StateGraph(VulnFlowState)
        workflow.add_node("ingest", ingest_node)
        workflow.add_node("dedupe", dedupe_node)
        workflow.add_node("rootcause", rootcause_node)
        workflow.add_node("policy", policy_node)
        workflow.add_node("plan", plan_node)
        workflow.add_node("reconcile", reconcile_node)
        workflow.add_node("approve", approve_node)
        workflow.add_node("fix", fix_node)
        workflow.add_node("test", test_node)
        workflow.add_node("pr", pr_node)
        workflow.add_node("verify", verify_node)
        workflow.add_node("exception", exception_node)

        def _prepare_retry_node(st: VulnFlowState) -> VulnFlowState:
            st.retry_count += 1
            return st

        def _lg_route_after_test(st: VulnFlowState) -> str:
            # Evaluate on a shallow copy so LangGraph state updates happen cleanly in _prepare_retry_node.
            return route_after_test(copy.copy(st))

        def _lg_route_after_verify(st: VulnFlowState) -> str:
            return route_after_verify(copy.copy(st))

        workflow.add_node("retry", _prepare_retry_node)

        def route_entry(st: VulnFlowState) -> str:
            if st.terminal_status in ("pending_approval", "running") and st.plans:
                return "approve"
            return "ingest"

        workflow.set_conditional_entry_point(
            route_entry,
            {"ingest": "ingest", "approve": "approve"},
        )
        workflow.add_edge("ingest", "dedupe")
        workflow.add_edge("dedupe", "rootcause")
        workflow.add_edge("rootcause", "policy")

        workflow.add_conditional_edges(
            "policy",
            route_after_policy,
            {"plan": "plan", "exception": "exception"},
        )
        workflow.add_conditional_edges(
            "plan",
            route_after_plan,
            {"reconcile": "reconcile", "approve": "approve", "verify": "verify"},
        )
        workflow.add_conditional_edges(
            "reconcile",
            route_after_reconcile,
            {"approve": "approve", "verify": "verify", "end": END},
        )
        workflow.add_conditional_edges(
            "approve",
            route_after_approve,
            {"fix": "fix", "exception": "exception", "pause": END, "end": END},
        )
        workflow.add_edge("fix", "test")
        workflow.add_conditional_edges(
            "test",
            _lg_route_after_test,
            {"verify": "verify", "fix": "retry", "exception": "exception"},
        )
        workflow.add_edge("retry", "fix")
        workflow.add_conditional_edges(
            "verify",
            _lg_route_after_verify,
            {"fix": "retry", "pr": "pr", "end": END},
        )
        workflow.add_edge("pr", END)
        workflow.add_edge("exception", END)

        return workflow.compile()
    except ImportError:
        return VulnFlowWorkflow()


# Helper function to run a workflow run directly
def run_workflow(state: Optional[VulnFlowState] = None, **kwargs: Any) -> VulnFlowState:
    """Run an end-to-end VulnFlow workflow instance."""
    wf_state = state or VulnFlowState(**kwargs)
    runner = build_graph()
    if hasattr(runner, "invoke"):
        config = {
            "tags": ["vulnflow", wf_state.mode, wf_state.scanner],
            "metadata": {
                "run_id": wf_state.run_id,
                "repo_path": wf_state.repo_path,
                "scanner": wf_state.scanner,
                "mode": wf_state.mode,
            },
        }
        result = runner.invoke(wf_state, config=config)
        return result if isinstance(result, VulnFlowState) else VulnFlowState(**result)
    return runner.execute(wf_state)
