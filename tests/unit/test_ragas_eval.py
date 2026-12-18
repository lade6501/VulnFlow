"""
tests/unit/test_ragas_eval.py
Validates RAGAS evaluation harness (offline grounding, LLM-judge scoring, and run_eval integration).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from evals.ragas_eval import (
    RAGASJudgeScores,
    RAGASSample,
    build_ragas_samples,
    evaluate_ragas,
)
from evals.run_eval import run_all_scenarios
from vulnflow.llm.base import LLMClient, LLMMessage, LLMResponse, LLMUsage


class _FakeJudgeClient(LLMClient):
    """Deterministic structured LLM judge mock for testing RAGAS judge flow."""

    def __init__(self, scores: RAGASJudgeScores) -> None:
        super().__init__(default_model="fake-judge-v1")
        self._scores = scores
        self.prompts_seen: List[str] = []

    def get_provider_name(self) -> str:
        return "fake-judge"

    def complete(
        self,
        messages: List[LLMMessage | Dict[str, str]],
        model: str | None = None,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        del max_tokens, kwargs
        norm = self._normalize_messages(messages)
        self.prompts_seen.append("\n".join(m.content for m in norm))
        return LLMResponse(
            content=json.dumps(self._scores.model_dump()),
            model=model or self.default_model,
            provider="fake-judge",
            usage=LLMUsage(prompt_tokens=100, completion_tokens=40, total_tokens=140),
        )


def test_ragas_offline_evaluation_passes_baseline(tmp_path: Path) -> None:
    """Offline RAGAS evaluation scores retrieval & grounding across built-in advisories."""
    out_file = tmp_path / "ragas.json"
    samples = build_ragas_samples(enable_llm=False)
    assert len(samples) >= 4

    payload = evaluate_ragas(samples=samples, live=False, threshold=0.8, output_path=out_file)
    assert out_file.exists()
    assert payload["scorer_modes"] == ["deterministic_offline"]
    assert payload["total_samples"] == len(samples)
    assert payload["failed_samples"] == 0
    assert payload["metrics"]["faithfulness"] >= 0.8
    assert payload["metrics"]["context_recall"] >= 0.8


def test_ragas_offline_detects_ungrounded_version_hallucination() -> None:
    """Hallucinated fix versions not present in context or input reduce faithfulness."""
    bad_sample = RAGASSample(
        sample_id="hallucinated-1",
        question="How to fix lodash CVE-2020-8203?",
        package="npm:lodash",
        ecosystem="npm",
        current_version="4.17.15",
        cve="CVE-2020-8203",
        ground_truth_fixed_versions=["4.17.21"],
        ground_truth_cves=["CVE-2020-8203"],
        retrieved_contexts=["[ADV-1] package=npm:lodash cve=CVE-2020-8203 fixed_versions=[4.17.21]"],
        retrieved_chunks=[
            {
                "chunk_id": "ADV-1",
                "package": "npm:lodash",
                "cve": "CVE-2020-8203",
                "fixed_versions": ["4.17.21"],
                "title": "Prototype Pollution",
                "description": "Upgrade to 4.17.21.",
            }
        ],
        answer="Upgrade lodash to 9.9.9 or 8.8.8 to resolve CVE-2099-0001. [FAKE-CHUNK]",
        cited_chunk_ids=["FAKE-CHUNK"],
        available_chunk_ids=["ADV-1"],
    )

    payload = evaluate_ragas(samples=[bad_sample], live=False, threshold=0.8, output_path=None)
    assert payload["failed_samples"] == 1
    assert payload["metrics"]["faithfulness"] < 0.5


def test_ragas_llm_judge_mode_uses_structured_client_with_delimiters(tmp_path: Path) -> None:
    """Structured LLM judge path formats untrusted boundaries and aggregates scores."""
    judge = _FakeJudgeClient(
        RAGASJudgeScores(
            faithfulness=0.95,
            answer_relevancy=0.9,
            context_precision=1.0,
            context_recall=1.0,
            rationale="All claims supported by retrieved advisory.",
        )
    )
    samples = build_ragas_samples(enable_llm=False)[:1]
    payload = evaluate_ragas(
        samples=samples,
        judge_client=judge,
        live=False,
        prefer_ragas_library=False,
        output_path=tmp_path / "ragas_judge.json",
    )
    assert payload["scorer_modes"] == ["llm_judge"]
    assert payload["passed_samples"] == 1
    assert payload["metrics"]["faithfulness"] == 0.95
    assert len(judge.prompts_seen) == 1
    assert "<retrieved_advisory_contexts>" in judge.prompts_seen[0]
    assert "<generated_remediation_answer>" in judge.prompts_seen[0]


def test_run_eval_supports_opt_in_ragas_summary(tmp_path: Path) -> None:
    """Opt-in include_ragas attaches RAGAS summary without altering scenario behavior."""
    scenarios_dir = Path(__file__).resolve().parents[2] / "evals" / "scenarios"
    tmp_scenarios = tmp_path / "scenarios"
    tmp_scenarios.mkdir()
    # Copy one fast deterministic scenario to verify end-to-end integration quickly
    src = scenarios_dir / "simple-bump.yaml"
    (tmp_scenarios / "simple-bump.yaml").write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    out_file = tmp_path / "eval_out.json"
    payload = run_all_scenarios(
        scenarios_dir=tmp_scenarios,
        output_path=out_file,
        enable_llm=False,
        include_ragas=True,
    )
    assert payload["llm_mode"] == "deterministic"
    assert payload["passed_scenarios"] == 1
    assert "ragas" in payload
    assert payload["ragas"]["metrics"]["faithfulness"] >= 0.8
