"""
src/vulnflow/orchestrator/identity.py
Computes stable plan keys, fingerprints, branch names, and PR markers.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Dict, List, Optional

from vulnflow.contracts.remediation_plan import RemediationAction, RemediationPlan
from vulnflow.store.supabase_store import repository_identity

_MARKER_RE = re.compile(r"<!--\s*vulnflow:([^>]+?)\s*-->")
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9-]+")
_SAFE_MARKER_VAL_RE = re.compile(r"[^A-Za-z0-9_.:-]")


def resolve_repo_id(
    repo_path: Optional[str] = None,
    *,
    repo_slug: Optional[str] = None,
) -> str:
    """Return a deterministic repository identifier stable across checkouts."""
    configured = (
        repo_slug
        or os.getenv("VULNFLOW_REPOSITORY", "").strip()
        or os.getenv("GITHUB_REPOSITORY", "").strip()
        or os.getenv("CI_PROJECT_PATH", "").strip()
        or None
    )
    return repository_identity(repo_path, configured)


def extract_issue_references(plan: RemediationPlan) -> List[str]:
    """Extract sorted, secret-free issue/advisory/rule references from plan evidence."""
    refs: set[str] = set()
    for ev in plan.evidence or []:
        if not isinstance(ev, dict):
            continue
        for key in ("cve", "ghsa", "osv_id", "advisory_id", "rule_id"):
            val = ev.get(key)
            if val:
                refs.add(f"{key}:{str(val).strip().lower()}")
        aliases = ev.get("aliases")
        if isinstance(aliases, list):
            for alias in aliases:
                if alias:
                    refs.add(f"alias:{str(alias).strip().lower()}")
        if ev.get("rule_id") and ev.get("file_path"):
            refs.add(f"location:{str(ev['file_path']).strip().lower()}")
    return sorted(refs)


def compute_plan_key(
    repo_id: str,
    root_cause_id: str,
    action: RemediationAction | str,
) -> str:
    """Compute a stable SHA-256 plan key from repo ID, root cause ID, and action class."""
    action_val = action.value if isinstance(action, RemediationAction) else str(action).strip().lower()
    payload = {
        "schema": 1,
        "repo_id": repo_id.strip().lower(),
        "root_cause_id": root_cause_id.strip().lower(),
        "action": action_val,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_plan_fingerprint(plan: RemediationPlan) -> str:
    """Compute SHA-256 fingerprint of target package, version, action, tier, findings, and refs."""
    action_val = (
        plan.action.value if isinstance(plan.action, RemediationAction) else str(plan.action).lower()
    )
    tier_val = (
        plan.risk_tier.value if hasattr(plan.risk_tier, "value") else str(plan.risk_tier).lower()
    )
    payload = {
        "schema": 1,
        "target_package": (plan.target_package or "").strip().lower(),
        "target_version": (plan.target_version or "").strip(),
        "action": action_val,
        "risk_tier": tier_val,
        "finding_ids": sorted(str(fid) for fid in (plan.finding_ids or []) if fid),
        "issue_references": extract_issue_references(plan),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def infer_plan_ecosystem(
    plan: RemediationPlan,
    default_ecosystem: str = "npm",
) -> str:
    """Infer normalized package ecosystem for a dependency remediation plan."""
    for candidate in (plan.target_package or "", plan.root_cause_id or ""):
        lower = candidate.lower()
        if "pip:" in lower or "pypi:" in lower or "python:" in lower:
            return "PyPI"
        if "npm:" in lower or "node:" in lower:
            return "npm"
        if "maven:" in lower:
            return "maven"
    norm = (default_ecosystem or "npm").strip().lower()
    if norm in {"pip", "pypi", "python"}:
        return "PyPI"
    if norm in {"npm", "node"}:
        return "npm"
    if norm == "maven":
        return "maven"
    return norm or "npm"


def derive_campaign_key(repo_id: str, plan_keys: List[str]) -> str:
    """Compute a stable SHA-256 key for a multi-plan dependency campaign."""
    payload = {
        "schema": 1,
        "repo_id": repo_id.strip().lower(),
        "plan_keys": sorted(set(plan_keys)),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _slugify_root_cause(root_cause_id: str) -> str:
    cleaned = root_cause_id.strip()
    if cleaned.startswith("PKG-"):
        cleaned = cleaned[4:]
    cleaned = cleaned.lower().replace(":", "-").replace("/", "-").replace("_", "-")
    slug = _SAFE_SLUG_RE.sub("-", cleaned).strip("-")
    if len(slug) > 40:
        slug = slug[:40].rstrip("-")
    return slug or "remediation"


def derive_branch_name(
    plan_key: str,
    root_cause_id: str = "",
    *,
    is_campaign: bool = False,
) -> str:
    """Derive deterministic branch name from plan_key keeping vulnflow/ prefix and slug style."""
    short_hash = plan_key[:8]
    if is_campaign:
        return f"vulnflow/campaign-{short_hash}"
    slug = _slugify_root_cause(root_cause_id) if root_cause_id else "remediation"
    return f"vulnflow/fix-{slug}-{short_hash}"


def assign_plan_identity(
    plan: RemediationPlan,
    *,
    repo_id: str,
) -> RemediationPlan:
    """Populate plan_key, fingerprint, and default branch_name on a RemediationPlan."""
    plan.plan_key = compute_plan_key(repo_id, plan.root_cause_id, plan.action)
    plan.fingerprint = compute_plan_fingerprint(plan)
    if not plan.branch_name:
        plan.branch_name = derive_branch_name(plan.plan_key, plan.root_cause_id)
    return plan


def build_pr_marker(plan_key: str, fingerprint: str, run_id: str) -> str:
    """Build hidden HTML marker embedded in PR bodies (never contains secrets)."""
    safe_key = _SAFE_MARKER_VAL_RE.sub("", plan_key)
    safe_fp = _SAFE_MARKER_VAL_RE.sub("", fingerprint)
    safe_run = _SAFE_MARKER_VAL_RE.sub("", run_id)
    return f"<!-- vulnflow:plan_key={safe_key};fingerprint={safe_fp};run={safe_run} -->"


def parse_pr_markers(body: Optional[str]) -> List[Dict[str, str]]:
    """Parse all hidden VulnFlow markers from a PR body."""
    if not body:
        return []
    markers: List[Dict[str, str]] = []
    for match in _MARKER_RE.finditer(body):
        raw_fields = match.group(1).strip()
        parsed: Dict[str, str] = {}
        for part in raw_fields.split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            k_clean = k.strip()
            v_clean = v.strip()
            if k_clean in {"plan_key", "fingerprint", "run"} and v_clean:
                parsed[k_clean] = v_clean
        if parsed.get("plan_key") and parsed.get("fingerprint"):
            markers.append(parsed)
    return markers


def parse_pr_marker(
    body: Optional[str],
    *,
    plan_key: Optional[str] = None,
) -> Optional[Dict[str, str]]:
    """Parse a VulnFlow marker from a PR body, optionally matching plan_key."""
    markers = parse_pr_markers(body)
    if not markers:
        return None
    if plan_key:
        for item in markers:
            if item.get("plan_key") == plan_key:
                return item
        return None
    return markers[0]


def append_pr_marker(body: str, markers: List[str] | str) -> str:
    """Append one or more hidden markers to a PR body without duplicating."""
    marker_list = [markers] if isinstance(markers, str) else list(markers)
    clean_body = body.rstrip()
    additions = [m for m in marker_list if m and m not in clean_body]
    if not additions:
        return body
    return clean_body + "\n\n" + "\n".join(additions)
