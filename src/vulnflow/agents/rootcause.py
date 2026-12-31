"""
src/vulnflow/agents/rootcause.py
Agent that traces transitive vulnerabilities through dependency graphs to their root cause parents.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field
from typing import Any

from vulnflow.contracts.finding import Finding, FindingType
from vulnflow.knowledge.graph.build_from_tree import DependencyGraph
from vulnflow.knowledge.graph.queries import find_root_cause
from vulnflow.llm import LLMClient

logger = logging.getLogger("vulnflow.agents.rootcause")


@dataclass
class RootCauseResult:
    """Analysis result identifying the root cause dependency for a finding."""

    root_cause_id: str
    root_cause_package: str
    is_direct: bool
    dependency_chain: list[str]
    explanation: str
    all_direct_ancestors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RootCauseAgent:
    """
    Reasoning agent that traces findings through dependency graphs to identify
    the responsible direct manifest dependency.
    """

    def __init__(self, client: LLMClient | None = None) -> None:
        self.client = client

    def analyze_finding(
        self,
        finding: Finding,
        graph: DependencyGraph | None = None,
        repo_path: str | None = None,
        ecosystem: str = "npm",
    ) -> RootCauseResult:
        """
        Identify the root cause parent dependency and generate an engineering explanation.
        """
        if getattr(finding, "type", None) == FindingType.SECRET or str(getattr(finding, "type", "")).lower() == "secret":
            file_path = finding.location.file_path if finding.location else "unknown file"
            meta = getattr(finding, "metadata", {}) or {}
            rule_id = meta.get("rule_id") or finding.id
            desc = meta.get("description") or getattr(finding, "raw_ref", "") or "Hardcoded secret or credential"
            return RootCauseResult(
                root_cause_id=f"SECRET-{rule_id}",
                root_cause_package="secret:credentials",
                is_direct=True,
                dependency_chain=[f"secret:{file_path}"],
                explanation=f"Hardcoded credential exposure detected in {file_path} ({desc}).",
            )

        if getattr(finding, "type", None) == FindingType.SAST or str(getattr(finding, "type", "")).lower() == "sast":
            file_path = finding.location.file_path if finding.location else "unknown file"
            line_no = finding.location.line if finding.location else None
            meta = getattr(finding, "metadata", {}) or {}
            rule_id = str(meta.get("rule_id") or finding.package.replace("sast:", "") or finding.id)
            desc = str(meta.get("message") or meta.get("rule_name") or "Source code security vulnerability")
            loc_suffix = f":{line_no}" if line_no is not None else ""
            return RootCauseResult(
                root_cause_id=f"SAST-{file_path}:{rule_id}",
                root_cause_package=f"sast:{rule_id}",
                is_direct=True,
                dependency_chain=[f"sast:{file_path}{loc_suffix}"],
                explanation=f"Static analysis finding ({rule_id}) in {file_path}{loc_suffix}: {desc}.",
            )

        dep_path = finding.location.dependency_path if finding.location else []
        res = find_root_cause(
            package=finding.package,
            version=finding.version,
            graph=graph,
            repo_path=repo_path,
            dependency_path=dep_path,
            ecosystem=ecosystem,
        )

        rc_id = res["root_cause_id"]
        rc_pkg = res["root_cause_package"]
        is_direct = res["is_direct"]
        chain = res.get("dependency_chain", [finding.package])

        if is_direct:
            explanation = f"Package {finding.package}@{finding.version} is directly declared in repository manifest."
        else:
            chain_str = " -> ".join(chain)
            explanation = (
                f"Vulnerability in transitive dependency {finding.package}@{finding.version} "
                f"was introduced via direct parent {rc_pkg} (dependency path: {chain_str}). "
                f"Remediating {rc_pkg} or applying a dependency resolution override is required."
            )

        return RootCauseResult(
            root_cause_id=rc_id,
            root_cause_package=rc_pkg,
            is_direct=is_direct,
            dependency_chain=chain,
            explanation=explanation,
            all_direct_ancestors=list(res.get("all_direct_ancestors") or [rc_pkg]),
        )

    def group_findings(
        self,
        findings: list[Finding],
        graph: DependencyGraph | None = None,
        repo_path: str | None = None,
        ecosystem: str = "npm",
    ) -> list[dict[str, Any]]:
        """
        Group multiple findings by their common root cause parent dependency.
        When a vulnerable transitive dependency is pinned by multiple direct parents
        in the lockfile graph, attribute it to every holding parent so they remediate together.
        """
        groups: dict[str, dict[str, Any]] = {}

        for f in findings:
            analysis = self.analyze_finding(f, graph=graph, repo_path=repo_path, ecosystem=ecosystem)
            target_ancestors = (
                analysis.all_direct_ancestors
                if (not analysis.is_direct and analysis.all_direct_ancestors)
                else [analysis.root_cause_package]
            )
            f_dict = f.to_dict()
            for anc_pkg in target_ancestors:
                rc_id = (
                    analysis.root_cause_id
                    if anc_pkg == analysis.root_cause_package
                    else f"PKG-{anc_pkg}"
                )
                chain = (
                    analysis.dependency_chain
                    if anc_pkg == analysis.root_cause_package
                    else [anc_pkg, f.package]
                )
                if rc_id not in groups:
                    groups[rc_id] = {
                        "root_cause_id": rc_id,
                        "root_cause_package": anc_pkg,
                        "is_direct": analysis.is_direct,
                        "dependency_chain": chain,
                        "explanation": analysis.explanation,
                        "findings": [],
                    }
                groups[rc_id]["findings"].append(f_dict)

        logger.info(
            "RootCauseAgent grouped %d finding(s) into %d root cause cluster(s)",
            len(findings),
            len(groups),
        )
        return list(groups.values())


# Global default instance
default_rootcause_agent = RootCauseAgent()
