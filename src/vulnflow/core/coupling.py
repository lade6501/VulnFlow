"""Shared coupled-dependency clustering across planning, execution, reporting, and approvals."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vulnflow.contracts.finding import Finding
from vulnflow.contracts.remediation_plan import RemediationAction, RemediationPlan


def bare_pkg_name(name: str | None) -> str:
    """Return lowercase unprefixed package name (strip PKG- and ecosystem: prefixes)."""
    if not name:
        return ""
    cleaned = str(name).replace("PKG-", "").strip()
    if ":" in cleaned:
        _, cleaned = cleaned.split(":", 1)
    return cleaned.lower()


def lockfile_dependency_closure(repo_p: Path) -> dict[str, set[str]]:
    """
    Build a bounded package -> transitive dependency closure from package-lock.json
    so coupled plans sharing transitive CVEs or parent-child lockfile edges group together.
    """
    lock_path = repo_p / "package-lock.json"
    if not lock_path.is_file() or lock_path.is_symlink():
        return {}
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(data, dict):
        return {}

    direct_edges: dict[str, set[str]] = {}
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, entry in packages.items():
            if not isinstance(entry, dict) or not isinstance(key, str):
                continue
            if "node_modules/" not in key:
                continue
            pkg_name = key.rsplit("node_modules/", 1)[-1].lower()
            deps = entry.get("dependencies")
            if isinstance(deps, dict):
                bucket = direct_edges.setdefault(pkg_name, set())
                for dep_name in deps:
                    if isinstance(dep_name, str) and dep_name:
                        bucket.add(dep_name.lower())

    legacy_deps = data.get("dependencies")
    if isinstance(legacy_deps, dict):
        for pkg_name, entry in legacy_deps.items():
            if not isinstance(entry, dict) or not isinstance(pkg_name, str):
                continue
            bucket = direct_edges.setdefault(pkg_name.lower(), set())
            for field_name in ("requires", "dependencies"):
                sub = entry.get(field_name)
                if isinstance(sub, dict):
                    for dep_name in sub:
                        if isinstance(dep_name, str) and dep_name:
                            bucket.add(dep_name.lower())

    closure: dict[str, set[str]] = {}
    for root_pkg in direct_edges:
        visited: set[str] = set()
        frontier = list(direct_edges.get(root_pkg, ()))
        hops = 0
        while frontier and hops < 4 and len(visited) < 250:
            next_frontier: list[str] = []
            for dep in frontier:
                if dep == root_pkg or dep in visited:
                    continue
                visited.add(dep)
                for nxt in direct_edges.get(dep, ()):
                    if nxt not in visited:
                        next_frontier.append(nxt)
            frontier = next_frontier
            hops += 1
        closure[root_pkg] = visited
    return closure


def _plan_pkg_sets(
    eco_plans: list[RemediationPlan],
    findings: list[Finding],
    lock_closure: dict[str, set[str]],
) -> tuple[list[set[str]], list[set[str]], list[set[str]]]:
    """Compute per-plan own packages, finding/dep-path packages, and lockfile closures."""
    finding_by_id = {f.id: f for f in findings}
    own_pkgs: list[set[str]] = []
    finding_pkgs: list[set[str]] = []
    closures: list[set[str]] = []

    for plan in eco_plans:
        own: set[str] = set()
        for raw_name in (plan.target_package, plan.root_cause_id):
            bare = bare_pkg_name(raw_name)
            if bare:
                own.add(bare)
        own_pkgs.append(own)

        fpkgs: set[str] = set()
        for fid in plan.finding_ids:
            finding = finding_by_id.get(fid)
            if not finding:
                continue
            bare_f = bare_pkg_name(finding.package)
            if bare_f:
                fpkgs.add(bare_f)
            loc = getattr(finding, "location", None)
            for hop in (getattr(loc, "dependency_path", None) or []):
                bare_hop = bare_pkg_name(hop)
                if bare_hop:
                    fpkgs.add(bare_hop)
        finding_pkgs.append(fpkgs)

        cl: set[str] = set()
        for pkg in own:
            cl.update(lock_closure.get(pkg, ()))
        closures.append(cl)

    return own_pkgs, finding_pkgs, closures


def find_coupled_plan_clusters(
    eco_plans: list[RemediationPlan],
    findings: list[Finding],
    lock_closure: dict[str, set[str]],
) -> list[list[RemediationPlan]]:
    """
    Partition same-ecosystem dependency plans into connected components where plans
    share transitive findings, finding dependency paths, or lockfile dependency edges.
    """
    n = len(eco_plans)
    if n <= 1:
        return [eco_plans] if eco_plans else []

    own_pkgs, finding_pkgs, closures = _plan_pkg_sets(eco_plans, findings, lock_closure)
    parent = list(range(n))

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            parent[rb] = ra

    for i in range(n):
        for j in range(i + 1, n):
            coupled = bool(
                (own_pkgs[i] & finding_pkgs[j])
                or (own_pkgs[j] & finding_pkgs[i])
                or (own_pkgs[i] & closures[j])
                or (own_pkgs[j] & closures[i])
                or (finding_pkgs[i] & finding_pkgs[j])
                or (closures[i] & finding_pkgs[j])
                or (closures[j] & finding_pkgs[i])
            )
            if coupled:
                _union(i, j)

    grouped: dict[int, list[RemediationPlan]] = {}
    for idx, plan in enumerate(eco_plans):
        grouped.setdefault(_find(idx), []).append(plan)
    return list(grouped.values())


def coupled_cluster_details(
    plans: list[RemediationPlan],
    findings: list[Finding],
    repo_path: str | Path,
    default_ecosystem: str | None = None,
) -> list[dict[str, Any]]:
    """
    Return multi-plan coupled dependency clusters (len > 1) along with ecosystem
    and the shared transitive dependencies or parent-child lockfile packages linking them.
    """
    dep_plans = [
        p
        for p in plans
        if getattr(p, "action", None)
        in (RemediationAction.BUMP, RemediationAction.REPLACE)
    ]
    if len(dep_plans) <= 1:
        return []

    from vulnflow.orchestrator.identity import infer_plan_ecosystem

    lock_closure = (
        lockfile_dependency_closure(Path(repo_path)) if repo_path else {}
    )
    plans_by_eco: dict[str, list[RemediationPlan]] = {}
    for plan in dep_plans:
        eco = infer_plan_ecosystem(plan, default_ecosystem or "npm")
        plans_by_eco.setdefault(eco, []).append(plan)

    details: list[dict[str, Any]] = []
    for eco, eco_plans in plans_by_eco.items():
        if len(eco_plans) <= 1:
            continue
        own_pkgs, finding_pkgs, closures = _plan_pkg_sets(
            eco_plans, findings, lock_closure
        )
        index_by_id = {id(p): idx for idx, p in enumerate(eco_plans)}
        for cluster in find_coupled_plan_clusters(eco_plans, findings, lock_closure):
            if len(cluster) <= 1:
                continue
            idxs = [index_by_id[id(p)] for p in cluster]
            shared: set[str] = set()
            for a_pos in range(len(idxs)):
                ia = idxs[a_pos]
                for b_pos in range(a_pos + 1, len(idxs)):
                    ib = idxs[b_pos]
                    shared.update(own_pkgs[ia] & finding_pkgs[ib])
                    shared.update(own_pkgs[ib] & finding_pkgs[ia])
                    shared.update(own_pkgs[ia] & closures[ib])
                    shared.update(own_pkgs[ib] & closures[ia])
                    shared.update(finding_pkgs[ia] & finding_pkgs[ib])
                    shared.update(closures[ia] & finding_pkgs[ib])
                    shared.update(closures[ib] & finding_pkgs[ia])
            details.append(
                {
                    "ecosystem": eco,
                    "plans": cluster,
                    "shared_dependencies": sorted(shared),
                }
            )
    return details
