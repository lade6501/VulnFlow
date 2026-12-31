"""
tests/unit/test_sast_and_code_server.py
Validates Phase 1 (SAST contracts, SARIF ingestion, dedupe, policy/plan routing)
and Phase 2 (AST scope/references/syntax validation, package API inspection,
OpenRewrite/Ruff/built-in codemod execution, and FixerAgent SAST + Java support).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

from vulnflow.adapters.input.sarif import SARIFAdapter
from vulnflow.agents.fixer import FixerAgent
from vulnflow.agents.rootcause import RootCauseAgent
from vulnflow.contracts.finding import FindingType, SeverityLevel
from vulnflow.contracts.policy import PolicyStatus
from vulnflow.contracts.remediation_plan import (
    RemediationAction,
    RemediationPlan,
    RiskTier,
)
from vulnflow.contracts.state import VulnFlowState
from vulnflow.core.dedupe import deduplicate_findings
from vulnflow.core.risk import calculate_sast_risk_tier
from vulnflow.llm.base import LLMClient, LLMMessage, LLMResponse, LLMUsage
from vulnflow.mcp_servers.code_server import code_server
from vulnflow.orchestrator.nodes import (
    dedupe_node,
    ingest_node,
    plan_node,
    policy_node,
    rootcause_node,
)
from vulnflow.orchestrator.reconcile import is_patchable_plan


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "VulnFlow Bot"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "bot@vulnflow.dev"], cwd=str(repo_dir), check=True, capture_output=True)


class _MockSASTLLM(LLMClient):
    """Fake LLM returning a single CodeRefactorProposal."""

    def __init__(self, payload: Dict[str, Any]) -> None:
        super().__init__(default_model="mock-sast-v1")
        self._payload = payload

    def get_provider_name(self) -> str:
        return "mock-sast"

    def complete(
        self,
        messages: List[LLMMessage | Dict[str, str]],
        model: str | None = None,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> LLMResponse:
        del messages, temperature, max_tokens, kwargs
        return LLMResponse(
            content=json.dumps(self._payload),
            model=model or self.default_model,
            provider="mock-sast",
            usage=LLMUsage(prompt_tokens=100, completion_tokens=40, total_tokens=140),
        )


def test_sarif_adapter_parses_sast_with_cwe_and_code_flows() -> None:
    sarif_doc = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "python.lang.security.audit.sqli",
                                "name": "SQL Injection",
                                "properties": {"tags": ["security", "CWE-89"]},
                                "helpUri": "https://semgrep.dev/r/python.sqli",
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.sqli",
                        "level": "error",
                        "message": {"text": "User input reaches cursor.execute"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/db.py"},
                                    "region": {
                                        "startLine": 12,
                                        "snippet": {"text": 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")'},
                                    },
                                }
                            }
                        ],
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "app/routes.py"},
                                                        "region": {"startLine": 5},
                                                    },
                                                    "message": {"text": "request.args['id']"},
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "app/db.py"},
                                                        "region": {"startLine": 12},
                                                    },
                                                    "message": {"text": "cursor.execute(...)"},
                                                }
                                            },
                                        ]
                                    }
                                ]
                            }
                        ],
                    },
                    {
                        "ruleId": "python.lang.security.audit.sqli",
                        "level": "error",
                        "message": {"text": "Second SQLi sink"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/db.py"},
                                    "region": {"startLine": 28},
                                }
                            }
                        ],
                    },
                ],
            }
        ]
    }
    findings = SARIFAdapter(default_ecosystem="pip").parse_data(sarif_doc, repo="demo")
    assert len(findings) == 2
    assert all(f.type == FindingType.SAST for f in findings)
    assert findings[0].id != findings[1].id
    assert findings[0].location.file_path == "app/db.py"
    assert findings[0].location.line == 12
    assert findings[0].metadata["cwe"] == ["CWE-89"]
    assert len(findings[0].metadata["code_flows"]) == 1
    assert findings[0].severity == SeverityLevel.HIGH


def test_dedupe_preserves_distinct_sast_lines_and_collapses_cross_scanner_dupes() -> None:
    semgrep_sarif = {
        "runs": [
            {
                "tool": {"driver": {"name": "semgrep", "rules": [{"id": "sqli-rule", "properties": {"cwe": "CWE-89"}}]}},
                "results": [
                    {
                        "ruleId": "sqli-rule",
                        "level": "error",
                        "message": {"text": "SQLi 1"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 10}}}],
                    },
                    {
                        "ruleId": "sqli-rule",
                        "level": "warning",
                        "message": {"text": "SQLi 2"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 30}}}],
                    },
                ],
            },
            {
                "tool": {"driver": {"name": "codeql", "rules": [{"id": "sqli-rule", "properties": {"cwe": "CWE-89"}}]}},
                "results": [
                    {
                        "ruleId": "sqli-rule",
                        "level": "error",
                        "message": {"text": "SQLi 1"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 10}}}],
                    }
                ],
            },
        ]
    }
    raw = SARIFAdapter().parse_data(semgrep_sarif, repo="demo")
    deduped = deduplicate_findings(raw)
    assert len(deduped) == 2
    assert {f.location.line for f in deduped} == {10, 30}


def test_sast_pipeline_ingest_to_plan_produces_code_fix_plan(tmp_path: Path) -> None:
    sarif_file = tmp_path / "semgrep.sarif"
    sarif_file.write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "tool": {"driver": {"name": "semgrep", "rules": [{"id": "js.xss", "properties": {"tags": ["CWE-79"]}}]}},
                        "results": [
                            {
                                "ruleId": "js.xss",
                                "level": "error",
                                "message": {"text": "DOM XSS via innerHTML"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "src/view.js"},
                                            "region": {"startLine": 14},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    state = VulnFlowState(
        run_id="run-sast-1",
        repo_path=str(tmp_path),
        report_path=str(sarif_file),
        scanner="semgrep",
        ecosystem="npm",
    )
    state = ingest_node(state)
    state = dedupe_node(state)
    state = rootcause_node(state)
    state = policy_node(state)
    state = plan_node(state)

    assert len(state.plans) == 1
    plan = state.plans[0]
    assert plan.action == RemediationAction.CODE_FIX
    assert plan.policy_result.status == PolicyStatus.APPROVED.value
    assert plan.risk_tier == RiskTier.REVIEW
    assert is_patchable_plan(plan) is True
    assert calculate_sast_risk_tier("high", cwe_list=["CWE-79"]) == RiskTier.REVIEW


def test_rootcause_agent_handles_sast_without_package_graph() -> None:
    sarif = {
        "runs": [
            {
                "tool": {"driver": {"name": "semgrep", "rules": []}},
                "results": [
                    {
                        "ruleId": "java.sqli",
                        "level": "error",
                        "message": {"text": "Concatenated SQL"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/Repo.java"}, "region": {"startLine": 25}}}],
                    }
                ],
            }
        ]
    }
    findings = SARIFAdapter(default_ecosystem="maven").parse_data(sarif, repo="demo")
    rc = RootCauseAgent().analyze_finding(findings[0])
    assert rc.root_cause_id == "SAST-src/Repo.java:java.sqli"
    assert rc.root_cause_package == "sast:java.sqli"
    assert rc.is_direct is True


def test_code_server_ast_extract_scope_python_and_java(tmp_path: Path) -> None:
    py_file = tmp_path / "svc.py"
    py_file.write_text(
        "import os\nimport sqlite3\n\n"
        "def helper():\n    return 1\n\n"
        "def query_user(conn, uid):\n"
        '    cur = conn.cursor()\n    cur.execute(f"SELECT * FROM users WHERE id={uid}")\n'
        "    return cur.fetchall()\n",
        encoding="utf-8",
    )
    py_scope = code_server.ast_extract_scope(str(tmp_path), "svc.py", 9)
    assert py_scope["status"] == "ok"
    assert py_scope["symbol"] == "query_user"
    assert "import sqlite3" in py_scope["expanded_context"]
    assert "def helper" not in py_scope["scope_code"]

    java_file = tmp_path / "UserRepo.java"
    java_file.write_text(
        "package com.acme;\nimport java.sql.*;\n\n"
        "public class UserRepo {\n"
        "    public void find(Connection c, String id) throws SQLException {\n"
        '        Statement st = c.createStatement();\n        st.executeQuery("SELECT * FROM users WHERE id=" + id);\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    java_scope = code_server.ast_extract_scope(str(tmp_path), "UserRepo.java", 7)
    assert java_scope["status"] == "ok"
    assert java_scope["language"] == "java"
    assert java_scope["symbol"] == "find"
    assert "import java.sql.*;" in java_scope["expanded_context"]


def test_code_server_find_references_and_syntax_validation(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("# old_api in comment\nfrom pkg import old_api\nres = old_api(1)\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("from pkg import other\nval = other()\n", encoding="utf-8")

    refs = code_server.ast_find_references(str(tmp_path), "old_api")
    assert refs["status"] == "ok"
    assert refs["count"] == 2
    assert all(m["file_path"] == "a.py" for m in refs["matches"])

    assert code_server.ast_validate_syntax("a.py", "def ok():\n    return 1\n")["valid"] is True
    assert code_server.ast_validate_syntax("a.py", "def broken(:\n    pass\n")["valid"] is False
    assert code_server.ast_validate_syntax("App.java", "class A { void f() { }")["valid"] is False


def test_code_server_inspect_package_api_npm_and_pypi(tmp_path: Path) -> None:
    dts = tmp_path / "node_modules" / "my-pkg" / "index.d.ts"
    dts.parent.mkdir(parents=True)
    dts.write_text("export function createClient(opts: ClientOpts): Client;\n", encoding="utf-8")
    npm_api = code_server.inspect_package_api(str(tmp_path), "npm:my-pkg", symbol="createClient")
    assert npm_api["status"] == "ok"
    assert any("createClient" in sig for sig in npm_api["signatures"])

    pyi = tmp_path / ".venv" / "lib" / "python3.13" / "site-packages" / "demo_lib.pyi"
    pyi.parent.mkdir(parents=True)
    pyi.write_text("def parse_token(raw: str, *, strict: bool = True) -> dict: ...\n", encoding="utf-8")
    py_api = code_server.inspect_package_api(str(tmp_path), "pip:demo-lib", symbol="parse_token")
    assert py_api["status"] == "ok"
    assert any("parse_token(raw: str" in sig for sig in py_api["signatures"])


def test_code_server_builtin_ast_codemods_sqli_and_yaml(tmp_path: Path) -> None:
    app = tmp_path / "app.py"
    app.write_text(
        "import yaml\n\n"
        "def load_cfg(raw):\n"
        "    return yaml.load(raw)\n\n"
        "def get_user(cursor, user_id):\n"
        '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n',
        encoding="utf-8",
    )
    res = code_server.apply_builtin_codemods(str(tmp_path), cwe_list=["CWE-89", "CWE-502"])
    assert res["status"] == "applied"
    updated = app.read_text(encoding="utf-8")
    assert "yaml.safe_load(raw)" in updated
    assert 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))' in updated
    assert code_server.ast_validate_syntax("app.py", updated)["valid"] is True


def test_code_server_openrewrite_validation_and_execution(tmp_path: Path) -> None:
    bad = code_server.run_openrewrite(str(tmp_path), ["org.openrewrite.Foo; rm -rf /"])
    assert bad["status"] == "failed"

    (tmp_path / "pom.xml").write_text("<project></project>", encoding="utf-8")
    with (
        patch("vulnflow.mcp_servers.code_server._find_tool_binary", return_value="/usr/bin/mvn"),
        patch("vulnflow.mcp_servers.code_server.subprocess.run") as mock_run,
    ):
        mock_run.side_effect = [
            subprocess.CompletedProcess(args=["mvn"], returncode=0, stdout="", stderr=""),
            subprocess.CompletedProcess(args=["git", "diff", "--name-only"], returncode=0, stdout="src/Main.java\n", stderr=""),
            subprocess.CompletedProcess(args=["git", "diff"], returncode=0, stdout="--- a/src/Main.java\n+++ b/src/Main.java\n", stderr=""),
        ]
        res = code_server.run_openrewrite(str(tmp_path), ["org.openrewrite.java.security.UsePreparedStatement"])
    assert res["status"] == "applied"
    assert res["modified_files"] == ["src/Main.java"]


def test_code_server_ruff_fix_runs_on_python_repo(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    py_file = tmp_path / "mod.py"
    py_file.write_text("import os\nimport sys\n\nx = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True)

    res = code_server.run_ruff_fix(str(tmp_path), target_paths=["mod.py"], select="F401")
    assert res["status"] == "applied"
    assert "mod.py" in res["modified_files"]


def test_fixer_parses_java_and_typescript_errors() -> None:
    agent = FixerAgent()
    java_err = "[ERROR] /workspace/src/main/java/com/acme/App.java:[42,15] cannot find symbol"
    j_info = agent.parse_test_failure(java_err)
    assert j_info["failing_locations"][0]["file"] == "/workspace/src/main/java/com/acme/App.java"
    assert j_info["failing_locations"][0]["line"] == 42

    ts_err = "src/api.ts(18,7): error TS2339: Property 'oldMethod' does not exist."
    t_info = agent.parse_test_failure(ts_err)
    assert t_info["failing_locations"][0]["file"] == "src/api.ts"
    assert t_info["failing_locations"][0]["line"] == 18
    assert t_info["error_type"] == "TS2339"


def test_fixer_remediates_sast_finding_via_codemod_and_llm_fallback(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    db_file = tmp_path / "db.py"
    db_file.write_text(
        "def find_user(cursor, name):\n"
        '    cursor.execute(f"SELECT * FROM users WHERE name = {name}")\n',
        encoding="utf-8",
    )
    view_file = tmp_path / "view.js"
    view_file.write_text(
        "function renderName(el, name) {\n"
        "  el.innerHTML = name;\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "branch", "vulnflow/fix-sqli"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "branch", "vulnflow/fix-xss"], cwd=str(tmp_path), check=True, capture_output=True)

    sqli_plan = RemediationPlan(
        id="PLAN-SQLI",
        finding_ids=["FND-SQLI"],
        root_cause_id="SAST-db.py:sqli",
        action=RemediationAction.CODE_FIX,
        target_package="sast:sqli",
        evidence=[{"file_path": "db.py", "line": 2, "cwe": ["CWE-89"], "rule_id": "sqli"}],
    )
    res_sqli = FixerAgent().remediate_sast_finding(sqli_plan, tmp_path, branch="vulnflow/fix-sqli")
    assert res_sqli is not None
    assert res_sqli["type"] == "deterministic_codemod"
    assert 'cursor.execute("SELECT * FROM users WHERE name = ?", (name,))' in db_file.read_text(encoding="utf-8")

    llm = _MockSASTLLM(
        {
            "symbol": "renderName",
            "old_code": "  el.innerHTML = name;",
            "new_code": "  el.textContent = name;",
            "rationale": "Use textContent instead of innerHTML to prevent DOM XSS.",
        }
    )
    xss_plan = RemediationPlan(
        id="PLAN-XSS",
        finding_ids=["FND-XSS"],
        root_cause_id="SAST-view.js:xss",
        action=RemediationAction.CODE_FIX,
        target_package="sast:xss",
        evidence=[{"file_path": "view.js", "line": 2, "cwe": ["CWE-79"], "rule_id": "xss", "message": "DOM XSS"}],
    )
    res_xss = FixerAgent(llm_client=llm).remediate_sast_finding(xss_plan, tmp_path, branch="vulnflow/fix-xss")
    assert res_xss is not None
    assert res_xss["type"] == "sast_code_fix"
    assert "el.textContent = name;" in view_file.read_text(encoding="utf-8")


def test_fixer_remediate_sast_rejects_s603_regression_and_retries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """SAST LLM pre-check catches Ruff S602->S603 regressions before commit and retries once."""
    import shutil

    from vulnflow.agents.fixer import FixerAgent
    from vulnflow.mcp_servers import code_server as cs_mod

    if not cs_mod._find_tool_binary("ruff"):
        pytest.skip("ruff binary unavailable in test environment")

    subprocess.run(["git", "init"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@vulnflow.dev"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(tmp_path), check=True, capture_output=True)
    cmd_file = tmp_path / "cmd.py"
    cmd_file.write_text(
        "import subprocess\n"
        "def run_cmd(cmd: str) -> bytes:\n"
        "    return subprocess.check_output(cmd, shell=True)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "branch", "vulnflow/fix-s602"], cwd=str(tmp_path), check=True, capture_output=True)

    # First proposal swaps shell=True -> cmd.split() (triggers Ruff S603); second uses allowlist.
    class _TwoStepLLM(LLMClient):
        def __init__(self) -> None:
            super().__init__(default_model="mock-sast")
            self.calls = 0

        def get_provider_name(self) -> str:
            return "mock"

        def complete(self, messages: Any, **_kw: Any) -> LLMResponse:
            self.calls += 1
            if self.calls == 1:
                payload = {
                    "symbol": "run_cmd",
                    "old_code": "    return subprocess.check_output(cmd, shell=True)",
                    "new_code": "    return subprocess.check_output(cmd.split())",
                    "rationale": "Avoid shell=True.",
                }
            else:
                payload = {
                    "symbol": "run_cmd",
                    "old_code": "    return subprocess.check_output(cmd, shell=True)",
                    "new_code": (
                        "    if cmd == 'date':\n"
                        "        return subprocess.check_output(['/bin/date'])\n"
                        "    raise ValueError('Disallowed command')"
                    ),
                    "rationale": "Use explicit command allowlist with full-path literal args.",
                }
            return LLMResponse(content=json.dumps(payload), model="mock-sast", provider="mock")

    del shutil
    monkeypatch.setattr(cs_mod.code_server, "apply_builtin_codemods", lambda *_a, **_kw: {"status": "unchanged"})
    monkeypatch.setattr(cs_mod.code_server, "run_semgrep_autofix", lambda *_a, **_kw: {"status": "unchanged"})
    monkeypatch.setattr(cs_mod.code_server, "run_ruff_fix", lambda *_a, **_kw: {"status": "unchanged"})

    llm = _TwoStepLLM()
    plan = RemediationPlan(
        id="PLAN-S602",
        finding_ids=["FND-S602"],
        root_cause_id="SAST-cmd.py:ruff.S602",
        action=RemediationAction.CODE_FIX,
        target_package="sast:ruff.S602",
        evidence=[{"file_path": "cmd.py", "line": 3, "cwe": ["CWE-78"], "rule_id": "ruff.S602"}],
    )
    res = FixerAgent(llm_client=llm).remediate_sast_finding(plan, tmp_path, branch="vulnflow/fix-s602")
    assert res is not None
    assert llm.calls == 2
    updated = cmd_file.read_text(encoding="utf-8")
    assert "['/bin/date']" in updated
    assert cs_mod.code_server.check_python_sast_rules("cmd.py", updated) == []
