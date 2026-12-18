"""
tests/unit/test_llm_report_grounding.py
Validates repo code-usage extraction for PlannerAgent and real LLM enrichment rendering in reports.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.unit.test_reporting import FIXED_TIME, report_state
from vulnflow.agents.planner import (
    BatchPlanEnrichment,
    BatchPlannerOutput,
    PlannerAgent,
    scan_repo_package_usage,
)
from vulnflow.contracts.report import GeneratedBy
from vulnflow.contracts.remediation_plan import (
    PolicyResult,
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.llm.base import LLMResponse, LLMUsage
from vulnflow.reporting.builder import build_run_report
from vulnflow.reporting.html_report import generate_html_report
from vulnflow.reporting.markdown import generate_markdown_report


class _CaptureBatchClient:
    default_model = "capture-model"

    def __init__(self, plan_id: str) -> None:
        self.plan_id = plan_id
        self.prompts: list[str] = []

    @staticmethod
    def get_provider_name() -> str:
        return "capture-provider"

    def structured_complete(self, **kwargs: Any) -> LLMResponse:
        msgs = kwargs.get("messages") or []
        self.prompts.append(
            "\n".join(getattr(m, "content", str(m)) for m in msgs)
        )
        return LLMResponse(
            content="ok",
            provider="capture-provider",
            model=self.default_model,
            usage=LLMUsage(prompt_tokens=150, completion_tokens=60, total_tokens=210, cost_estimate_usd=0.002),
            structured_data=BatchPlannerOutput(
                enrichments=[
                    BatchPlanEnrichment(
                        plan_id=self.plan_id,
                        breaking_change_assessment="axios 1.18.0 changes default FormData serialization in src/api/client.js.",
                        migration_steps=["Verify multipart request headers in src/api/client.js:3"],
                        repository_risks=["Shared HTTP client interceptor in src/api/client.js"],
                        suggested_tests=["npm test -- tests/api.test.js"],
                        cross_repository_sequence="",
                        approval_summary="Verify client.js request serialization before merging major bump.",
                        confidence=0.92,
                        missing_evidence=[],
                        cited_chunk_ids=["ADV-AXIOS-1"],
                    )
                ]
            ),
        )


def test_scan_repo_package_usage_finds_call_sites_and_skips_node_modules(tmp_path: Path) -> None:
    """Repository usage scanner extracts production/test files and symbols safely."""
    src_dir = tmp_path / "src" / "api"
    src_dir.mkdir(parents=True)
    (src_dir / "client.js").write_text(
        "const axios = require('axios');\n"
        "const api = axios.create({ baseURL: 'https://api.example.com' });\n"
        "module.exports = () => api.get('/health');\n",
        encoding="utf-8",
    )
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "api.test.js").write_text(
        "import axios from 'axios';\naxios.post('/login', {});\n",
        encoding="utf-8",
    )
    ignored = tmp_path / "node_modules" / "axios"
    ignored.mkdir(parents=True)
    (ignored / "index.js").write_text("axios.ignored();", encoding="utf-8")

    # Simulate CI checkout of VulnFlow inside .vulnflow-engine with many files
    engine_dir = tmp_path / ".vulnflow-engine" / "src"
    engine_dir.mkdir(parents=True)
    for idx in range(200):
        (engine_dir / f"mod_{idx:03d}.py").write_text("import axios\n", encoding="utf-8")

    usage = scan_repo_package_usage(tmp_path, "npm:axios", "npm")
    assert usage["production_files"] == ["src/api/client.js"]
    assert usage["test_files"] == ["tests/api.test.js"]
    assert "axios.create" in usage["observed_symbols"]
    assert "axios.post" in usage["observed_symbols"]
    assert all("node_modules" not in f for f in usage["files_with_usage"])
    assert all(".vulnflow-engine" not in f for f in usage["files_with_usage"])


def test_planner_enrichment_passes_repo_usage_and_surfaces_in_reports(tmp_path: Path) -> None:
    """Real LLM enrichment + repo usage render cleanly across RootCauseReport, StrategicDecision, HTML, and Markdown."""
    src_dir = tmp_path / "src" / "api"
    src_dir.mkdir(parents=True)
    (src_dir / "client.js").write_text(
        "const axios = require('axios');\nconst api = axios.create();\n",
        encoding="utf-8",
    )
    repo_usage = scan_repo_package_usage(tmp_path, "npm:axios", "npm")

    plan = RemediationPlan(
        id="PLAN-AXIOS-MAJOR",
        finding_ids=["FND-AXIOS"],
        root_cause_id="PKG-npm:axios",
        action=RemediationAction.BUMP,
        target_package="npm:axios",
        target_version="1.18.0",
        policy_result=PolicyResult(status="approved", rule_matched=">=1.7.4"),
        risk_tier=RiskTier.REVIEW,
        requires_approval=True,
        rationale=(
            "Upgrade npm:axios from 0.18.0 to 1.18.0 to resolve 1 vulnerability(ies): CVE-2026-67313.\n"
            "• Scope: Major version upgrade (potential breaking changes)."
        ),
    )

    client = _CaptureBatchClient(plan.id)
    planner = PlannerAgent(client=client, enable_llm=True, enrichment_mode="selective")  # type: ignore[arg-type]
    with patch("vulnflow.store.supabase_store.SupabaseStore.from_env", return_value=None):
        planner.enrich_plans_batch(
            [plan],
            {
                plan.id: {
                    "run_id": "RUN-grounding",
                    "current_version": "0.18.0",
                    "is_direct": True,
                    "dependency_path": ["npm:axios"],
                    "graph": {"blast_radius_tier": "LOW"},
                    "owners": {},
                    "advisories": [
                        {
                            "chunk_id": "ADV-AXIOS-1",
                            "cve": "CVE-2026-67313",
                            "title": "Axios FormData recursion",
                            "description": "Upgrade to 1.18.0.",
                            "fixed_versions": ["1.18.0"],
                        }
                    ],
                    "previous_outcomes": [],
                    "repo_usage": repo_usage,
                }
            },
            repo_path=str(tmp_path),
        )

    assert len(client.prompts) == 1
    assert "<untrusted_repo_call_sites>" in client.prompts[0]
    assert "src/api/client.js" in client.prompts[0]
    assert plan.llm_enrichment is not None
    assert plan.llm_enrichment["repo_usage"]["production_files"] == ["src/api/client.js"]

    state = report_state(mode="report")
    state.findings[0].package = "npm:axios"
    state.findings[0].version = "0.18.0"
    state.root_cause_groups[0]["root_cause_id"] = "PKG-npm:axios"
    state.root_cause_groups[0]["root_cause_package"] = "npm:axios"
    state.plans = [plan]
    state.approved_plans = []
    state.pending_approval_plans = [plan]

    report = build_run_report(state, generated_at=FIXED_TIME)
    root = report.root_causes[0]
    assert "src/api/client.js" in root.insights[1].text
    llm_insights = [ins for ins in root.insights if ins.generated_by == GeneratedBy.LLM]
    assert any(ins.category == "breaking_change_assessment" for ins in llm_insights)
    assert any(ins.category == "migration_guidance" for ins in llm_insights)
    assert all("Graph/RAG batch enrichment" not in ins.text for ins in root.insights)
    assert "src/api/client.js" in root.breaking_change_notes
    assert "src/api/client.js:3" in root.migration_notes
    assert any("Verify test: npm test -- tests/api.test.js" in act for act in root.remaining_developer_actions)

    major_decision = next(d for d in report.strategic_decisions if d.category == "breaking_upgrades")
    assert "src/api/client.js" in major_decision.finding
    assert "ADV-AXIOS-1" in major_decision.evidence_summary

    html = generate_html_report(report)
    md = generate_markdown_report(report)
    assert "src/api/client.js" in html
    assert r"src/api/client\.js" in md
    assert "FormData serialization" in md
    assert json.dumps(report.model_dump(mode="json"))
