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


def _resolve_lockfile_dep(
    packages: dict[str, Any], parent_key: str, dep_name: str
) -> str:
    """Resolve the installed version for dep_name under parent_key in package-lock v2/v3."""
    prefix = parent_key
    while True:
        cand_key = f"{prefix}/node_modules/{dep_name}" if prefix else f"node_modules/{dep_name}"
        entry = packages.get(cand_key)
        if isinstance(entry, dict) and entry.get("version"):
            return str(entry["version"]).strip()
        if "/node_modules/" in prefix:
            prefix = prefix.rsplit("/node_modules/", 1)[0]
        elif prefix:
            prefix = ""
        else:
            break
    top = packages.get(f"node_modules/{dep_name}")
    if isinstance(top, dict) and top.get("version"):
        return str(top["version"]).strip()
    return ""


def lockfile_pinned_closures(repo_p: Path) -> tuple[dict[str, set[tuple[str, str]]], dict[str, str]]:
    """
    Build bounded package -> {(dep_pkg, resolved_version)} closures plus top-level installed
    versions from package-lock.json so unrelated major/patched versions (e.g. debug@2.6.8 vs 3.2.7)
    never bridge independent packages into one giant bundle.
    """
    lock_path = repo_p / "package-lock.json"
    if not lock_path.is_file() or lock_path.is_symlink():
        return {}, {}
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}, {}
    if not isinstance(data, dict):
        return {}, {}

    top_versions: dict[str, str] = {}
    direct_edges: dict[str, set[tuple[str, str]]] = {}

    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, entry in packages.items():
            if not isinstance(entry, dict) or not isinstance(key, str):
                continue
            if "node_modules/" not in key:
                continue
            pkg_name = key.rsplit("node_modules/", 1)[-1].lower()
            pkg_ver = str(entry.get("version") or "").strip()
            if key == f"node_modules/{pkg_name}" and pkg_ver:
                top_versions[pkg_name] = pkg_ver
            deps = entry.get("dependencies")
            if isinstance(deps, dict):
                bucket = direct_edges.setdefault(pkg_name, set())
                for dep_name in deps:
                    if isinstance(dep_name, str) and dep_name:
                        resolved_ver = _resolve_lockfile_dep(packages, key, dep_name)
                        bucket.add((dep_name.lower(), resolved_ver))

    legacy_deps = data.get("dependencies")
    if isinstance(legacy_deps, dict):
        for pkg_name, entry in legacy_deps.items():
            if not isinstance(entry, dict) or not isinstance(pkg_name, str):
                continue
            pkg_lower = pkg_name.lower()
            pkg_ver = str(entry.get("version") or "").strip()
            if pkg_ver and pkg_lower not in top_versions:
                top_versions[pkg_lower] = pkg_ver
            bucket = direct_edges.setdefault(pkg_lower, set())
            for field_name in ("requires", "dependencies"):
                sub = entry.get(field_name)
                if isinstance(sub, dict):
                    for dep_name, sub_val in sub.items():
                        if not isinstance(dep_name, str) or not dep_name:
                            continue
                        dep_lower = dep_name.lower()
                        dep_ver = ""
                        if isinstance(sub_val, dict) and sub_val.get("version"):
                            dep_ver = str(sub_val["version"]).strip()
                        elif isinstance(legacy_deps.get(dep_name), dict):
                            dep_ver = str(legacy_deps[dep_name].get("version") or "").strip()
                        bucket.add((dep_lower, dep_ver))

    closure: dict[str, set[tuple[str, str]]] = {}
    for root_pkg in direct_edges:
        visited: set[tuple[str, str]] = set()
        frontier = list(direct_edges.get(root_pkg, ()))
        hops = 0
        while frontier and hops < 4 and len(visited) < 250:
            next_frontier: list[tuple[str, str]] = []
            for dep_pair in frontier:
                if dep_pair[0] == root_pkg or dep_pair in visited:
                    continue
                visited.add(dep_pair)
                for nxt in direct_edges.get(dep_pair[0], ()):
                    if nxt not in visited:
                        next_frontier.append(nxt)
            frontier = next_frontier
            hops += 1
        closure[root_pkg] = visited

    return closure, top_versions


def lockfile_dependency_closure(repo_p: Path) -> dict[str, set[str]]:
    """
    Build a bounded package -> transitive dependency name closure from package-lock.json.
    """
    pinned, _ = lockfile_pinned_closures(repo_p)
    return {pkg: {dep for dep, _ver in pairs} for pkg, pairs in pinned.items()}


def _items_overlap(a: set[tuple[str, str]], b: set[tuple[str, str]]) -> set[str]:
    """
    Return package names common to both sets, requiring matching versions whenever
    both sides carry a non-empty version string.
    """
    by_pkg_a: dict[str, set[str]] = {}
    for pkg, ver in a:
        by_pkg_a.setdefault(pkg, set()).add(ver)

    matched: set[str] = set()
    for pkg, ver_b in b:
        vers_a = by_pkg_a.get(pkg)
        if not vers_a:
            continue
        if not ver_b or "" in vers_a or ver_b in vers_a:
            matched.add(pkg)
    return matched


def _plan_item_sets(
    eco_plans: list[RemediationPlan],
    findings: list[Finding],
    lock_closure: dict[str, set[str]],
    pinned_closure: dict[str, set[tuple[str, str]]] | None = None,
    top_versions: dict[str, str] | None = None,
) -> tuple[list[set[tuple[str, str]]], list[set[tuple[str, str]]], list[set[tuple[str, str]]]]:
    """Compute per-plan version-aware own items, finding items, and lockfile closures."""
    finding_by_id = {f.id: f for f in findings}
    top_vers = top_versions or {}
    own_items: list[set[tuple[str, str]]] = []
    finding_items: list[set[tuple[str, str]]] = []
    closures: list[set[tuple[str, str]]] = []

    for plan in eco_plans:
        own_names: set[str] = set()
        for raw_name in (plan.target_package, plan.root_cause_id):
            bare = bare_pkg_name(raw_name)
            if bare:
                own_names.add(bare)

        fpairs: set[tuple[str, str]] = set()
        own_vers_from_findings: dict[str, set[str]] = {}
        for fid in plan.finding_ids:
            finding = finding_by_id.get(fid)
            if not finding:
                continue
            bare_f = bare_pkg_name(finding.package)
            ver_f = str(getattr(finding, "version", "") or "").strip()
            if bare_f:
                fpairs.add((bare_f, ver_f))
                if bare_f in own_names and ver_f:
                    own_vers_from_findings.setdefault(bare_f, set()).add(ver_f)
            loc = getattr(finding, "location", None)
            # Only rely on unversioned dependency_path hops when no pinned lockfile versions exist.
            if not pinned_closure:
                for hop in (getattr(loc, "dependency_path", None) or []):
                    bare_hop = bare_pkg_name(hop)
                    if bare_hop:
                        fpairs.add((bare_hop, ""))
        finding_items.append(fpairs)

        opairs: set[tuple[str, str]] = set()
        for pkg in own_names:
            f_vers = own_vers_from_findings.get(pkg)
            if f_vers:
                for v in f_vers:
                    opairs.add((pkg, v))
            elif top_vers.get(pkg):
                opairs.add((pkg, top_vers[pkg]))
            else:
                opairs.add((pkg, ""))
        own_items.append(opairs)

        cl: set[tuple[str, str]] = set()
        for pkg in own_names:
            if pinned_closure is not None and pkg in pinned_closure:
                cl.update(pinned_closure[pkg])
            else:
                for dep_pkg in lock_closure.get(pkg, ()):
                    cl.add((dep_pkg, ""))
        closures.append(cl)

    return own_items, finding_items, closures


def find_coupled_plan_clusters(
    eco_plans: list[RemediationPlan],
    findings: list[Finding],
    lock_closure: dict[str, set[str]],
    *,
    pinned_closure: dict[str, set[tuple[str, str]]] | None = None,
    top_versions: dict[str, str] | None = None,
) -> list[list[RemediationPlan]]:
    """
    Partition same-ecosystem dependency plans into connected components where plans
    share transitive findings, finding dependency paths, or version-compatible lockfile pins.
    """
    n = len(eco_plans)
    if n <= 1:
        return [eco_plans] if eco_plans else []

    own_items, finding_items, closures = _plan_item_sets(
        eco_plans, findings, lock_closure, pinned_closure, top_versions
    )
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
                _items_overlap(own_items[i], finding_items[j])
                or _items_overlap(own_items[j], finding_items[i])
                or _items_overlap(own_items[i], closures[j])
                or _items_overlap(own_items[j], closures[i])
                or _items_overlap(finding_items[i], finding_items[j])
                or _items_overlap(closures[i], finding_items[j])
                or _items_overlap(closures[j], finding_items[i])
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
    and the shared transitive dependencies or version-matched lockfile pins linking them.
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

    pinned_closure, top_versions = (
        lockfile_pinned_closures(Path(repo_path)) if repo_path else ({}, {})
    )
    lock_closure = {pkg: {dep for dep, _ver in pairs} for pkg, pairs in pinned_closure.items()}

    plans_by_eco: dict[str, list[RemediationPlan]] = {}
    for plan in dep_plans:
        eco = infer_plan_ecosystem(plan, default_ecosystem or "npm")
        plans_by_eco.setdefault(eco, []).append(plan)

    details: list[dict[str, Any]] = []
    for eco, eco_plans in plans_by_eco.items():
        if len(eco_plans) <= 1:
            continue
        own_items, finding_items, closures = _plan_item_sets(
            eco_plans, findings, lock_closure, pinned_closure, top_versions
        )
        index_by_id = {id(p): idx for idx, p in enumerate(eco_plans)}
        for cluster in find_coupled_plan_clusters(
            eco_plans,
            findings,
            lock_closure,
            pinned_closure=pinned_closure,
            top_versions=top_versions,
        ):
            if len(cluster) <= 1:
                continue
            idxs = [index_by_id[id(p)] for p in cluster]
            shared: set[str] = set()
            for a_pos in range(len(idxs)):
                ia = idxs[a_pos]
                for b_pos in range(a_pos + 1, len(idxs)):
                    ib = idxs[b_pos]
                    shared.update(_items_overlap(own_items[ia], finding_items[ib]))
                    shared.update(_items_overlap(own_items[ib], finding_items[ia]))
                    shared.update(_items_overlap(own_items[ia], closures[ib]))
                    shared.update(_items_overlap(own_items[ib], closures[ia]))
                    shared.update(_items_overlap(finding_items[ia], finding_items[ib]))
                    shared.update(_items_overlap(closures[ia], finding_items[ib]))
                    shared.update(_items_overlap(closures[ib], finding_items[ia]))
            details.append(
                {
                    "ecosystem": eco,
                    "plans": cluster,
                    "shared_dependencies": sorted(shared),
                }
            )
    return details
