"""Durable Supabase persistence for approval requests and workflow checkpoints.

The implementation talks to Supabase's PostgREST API with the Python standard
library.  This keeps the core VulnFlow installation small while still allowing
CI jobs running on ephemeral workers to share approval state.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from vulnflow.contracts.remediation_plan import RemediationPlan
from vulnflow.contracts.state import VulnFlowState
from vulnflow.core.redaction import redact_structure

logger = logging.getLogger("vulnflow.store.supabase")


class SupabaseStoreError(RuntimeError):
    """Raised when a configured Supabase persistence operation fails."""


@dataclass(frozen=True)
class SupabaseConfig:
    """Environment-backed connection and tenancy settings."""

    url: str
    key: str
    organization_slug: str
    repository_key: str | None = None
    required: bool = False
    timeout_seconds: float = 25.0

    @classmethod
    def from_env(cls) -> SupabaseConfig | None:
        url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
        key = (
            os.getenv("SUPABASE_SECRET_KEY", "").strip()
            or os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
            or os.getenv("SUPABASE_KEY", "").strip()
        )
        if not url or not key:
            return None

        repository_key = (
            os.getenv("VULNFLOW_REPOSITORY", "").strip()
            or os.getenv("GITHUB_REPOSITORY", "").strip()
            or os.getenv("CI_PROJECT_PATH", "").strip()
            or None
        )
        inferred_org = (
            repository_key.split("/", 1)[0]
            if repository_key and "/" in repository_key
            else "default"
        )
        org = os.getenv("VULNFLOW_ORG_SLUG", inferred_org).strip() or inferred_org
        required = os.getenv("VULNFLOW_SUPABASE_REQUIRED", "false").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        timeout_raw = os.getenv("VULNFLOW_SUPABASE_TIMEOUT_SECONDS", "25")
        try:
            timeout_seconds = max(1.0, float(timeout_raw))
        except ValueError:
            timeout_seconds = 25.0
        return cls(
            url=url,
            key=key,
            organization_slug=org,
            repository_key=repository_key,
            required=required,
            timeout_seconds=timeout_seconds,
        )


def _enum_value(value: Any) -> Any:
    return value.value if hasattr(value, "value") else value


def _stable_issue_references(plan: RemediationPlan) -> list[str]:
    """Extract scanner-independent advisory or secret-location references."""
    references: set[str] = set()
    for evidence in plan.evidence:
        if not isinstance(evidence, dict):
            continue
        for key in ("cve", "ghsa", "osv_id", "advisory_id", "rule_id"):
            value = evidence.get(key)
            if value:
                references.add(f"{key}:{str(value).lower()}")
        aliases = evidence.get("aliases", [])
        if isinstance(aliases, list):
            references.update(f"alias:{str(item).lower()}" for item in aliases if item)
        # A secret rule may occur in several files and require a different rotation plan.
        if evidence.get("rule_id") and evidence.get("file_path"):
            references.add(f"location:{str(evidence['file_path']).lower()}")
    return sorted(references)


def repository_identity(
    repo_path: str | None, configured_key: str | None = None
) -> str:
    """Return a stable repository identity, preferring CI/provider metadata."""
    if configured_key:
        return configured_key.strip().lower()
    candidate = Path(repo_path or ".").expanduser()
    try:
        return str(candidate.resolve()).lower()
    except OSError:
        return str(candidate).lower()


def explicit_repository_identity(
    repo_path: str | None, configured_key: str | None = None
) -> str:
    """Accept a dashboard-supplied repository key while preserving CI path mapping."""
    raw = (repo_path or "").strip()
    candidate = Path(raw).expanduser() if raw else None
    if (
        raw not in ("", ".", "workspace")
        and candidate is not None
        and not candidate.exists()
        and not candidate.is_absolute()
    ):
        return raw.lower()
    return repository_identity(repo_path, configured_key)


def approval_identity(
    plan: RemediationPlan,
    *,
    ecosystem: str = "unknown",
    environment: str | None = None,
    policy_version: str | None = None,
) -> str:
    """Build a deterministic identity for materially equivalent remediation plans."""
    policy = plan.policy_result
    payload = {
        "schema": 1,
        "ecosystem": (ecosystem or "unknown").lower(),
        "environment": environment or os.getenv("VULNFLOW_ENVIRONMENT", "default"),
        "policy_version": policy_version
        or os.getenv("VULNFLOW_POLICY_VERSION", "default"),
        # Finding IDs currently include the checkout path. They identify an
        # occurrence, not a cross-run remediation intent, so they are excluded.
        "issue_references": _stable_issue_references(plan),
        "root_cause_id": plan.root_cause_id,
        "target_package": plan.target_package,
        "action": _enum_value(plan.action),
        "target_version": plan.target_version,
        "risk_tier": _enum_value(plan.risk_tier),
        "policy_status": getattr(policy, "status", None),
        "policy_rule": getattr(policy, "rule_matched", None),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def plan_fingerprint(plan: RemediationPlan) -> str:
    """Compute or return the plan fingerprint used to detect material plan changes."""
    if getattr(plan, "fingerprint", None):
        return str(plan.fingerprint)
    # Exclude finding_ids because finding IDs depend on the checkout directory path.
    payload = {
        "schema": 1,
        "target_package": (plan.target_package or "").strip().lower(),
        "target_version": (plan.target_version or "").strip(),
        "action": str(_enum_value(plan.action)).lower(),
        "risk_tier": str(_enum_value(plan.risk_tier)).lower(),
        "issue_references": _stable_issue_references(plan),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def configured_approver_groups() -> list[str]:
    """Return the ordered groups required to approve a review-tier plan."""
    raw = os.getenv("VULNFLOW_APPROVER_GROUPS", "security,developer")
    groups = [group.strip().lower() for group in raw.split(",") if group.strip()]
    return list(dict.fromkeys(groups)) or ["security", "developer"]


class SupabaseStore:
    """Small PostgREST client for VulnFlow's Supabase schema and RPCs."""

    def __init__(self, config: SupabaseConfig) -> None:
        self.config = config
        self._summary_schema_missing_until: float = 0.0
        self._section_rpc_missing_until: float = 0.0

    @classmethod
    def from_env(cls) -> SupabaseStore | None:
        config = SupabaseConfig.from_env()
        return cls(config) if config else None

    def _request_raw(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        query: dict[str, str] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[Any, dict[str, str]]:
        url = f"{self.config.url}/rest/v1/{path.lstrip('/')}"
        if query:
            url = f"{url}?{urlencode(query)}"
        body = (
            json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
            if payload is not None
            else None
        )
        headers = {
            "apikey": self.config.key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        # New sb_secret_* keys are API keys, not JWTs, and must not be sent as
        # bearer tokens. Legacy service_role JWTs still require this header.
        if self.config.key.count(".") == 2:
            headers["Authorization"] = f"Bearer {self.config.key}"
        if extra_headers:
            headers.update(extra_headers)
        request = Request(url=url, data=body, headers=headers, method=method)
        normalized_path = path.lstrip("/")
        max_attempts = (
            2
            if method.upper() in {"GET", "HEAD"} or normalized_path == "rpc/vulnflow_save_checkpoint"
            else 1
        )
        raw = b""
        resp_headers: dict[str, str] = {}
        last_exc: Exception | None = None
        for attempt in range(max_attempts):
            try:
                with urlopen(request, timeout=self.config.timeout_seconds) as response:
                    raw = response.read()
                    raw_headers = getattr(response, "headers", None)
                    resp_headers = (
                        {k.lower(): v for k, v in raw_headers.items()}
                        if raw_headers is not None
                        else {}
                    )
                last_exc = None
                break
            except HTTPError as exc:
                details = exc.read().decode("utf-8", errors="replace")[:1000]
                raise SupabaseStoreError(
                    f"Supabase returned HTTP {exc.code}: {details}"
                ) from exc
            except (URLError, TimeoutError, OSError) as exc:
                last_exc = exc
                if attempt + 1 < max_attempts:
                    logger.warning(
                        "Transient Supabase error on %s %s; retrying once: %s",
                        method,
                        normalized_path,
                        exc,
                    )
                    time.sleep(0.5)
        if last_exc is not None:
            raise SupabaseStoreError(f"Could not reach Supabase: {last_exc}") from last_exc
        if not raw:
            return None, resp_headers
        try:
            return json.loads(raw.decode("utf-8")), resp_headers
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SupabaseStoreError("Supabase returned a non-JSON response") from exc

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        query: dict[str, str] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        data, _ = self._request_raw(
            method,
            path,
            payload=payload,
            query=query,
            extra_headers=extra_headers,
        )
        return data

    def _rpc(self, function_name: str, payload: dict[str, Any]) -> Any:
        return self._request(
            "POST", f"rpc/{quote(function_name, safe='')}", payload=payload
        )

    def _repo_key(self, repo_path: str | None, *, allow_explicit: bool = False) -> str:
        if allow_explicit:
            return explicit_repository_identity(repo_path, self.config.repository_key)
        return repository_identity(repo_path, self.config.repository_key)

    def _org_slug(
        self, repo_path: str | None = None, *, allow_explicit: bool = False
    ) -> str:
        """Use explicit org slug, or infer owner when local server targets owner/repo."""
        configured = (self.config.organization_slug or "default").strip().lower()
        if configured != "default" or not allow_explicit:
            return configured
        repo_key = self._repo_key(repo_path, allow_explicit=True)
        if "/" in repo_key and not repo_key.startswith("/"):
            owner = repo_key.split("/", 1)[0].strip()
            if owner:
                return owner
        return configured

    def claim_approval(
        self,
        state: VulnFlowState,
        plan: RemediationPlan,
        *,
        ttl_days: float = 30.0,
        rejected_cooldown_days: float = 7.0,
    ) -> dict[str, Any]:
        """Create or reuse the durable approval request for a plan occurrence."""
        approval_key = approval_identity(plan, ecosystem=state.ecosystem)
        fp = plan_fingerprint(plan)
        result = self._rpc(
            "vulnflow_claim_approval",
            {
                "p_organization_slug": self.config.organization_slug,
                "p_repository_key": self._repo_key(state.repo_path),
                "p_run_id": state.run_id,
                "p_plan_id": plan.id,
                "p_approval_key": approval_key,
                "p_context_hash": approval_key,
                "p_plan_snapshot": plan.to_dict(),
                "p_checkpoint_status": state.terminal_status,
                "p_required_groups": configured_approver_groups(),
                "p_plan_fingerprint": fp,
                "p_plan_key": getattr(plan, "plan_key", None),
                "p_ttl_days": ttl_days,
                "p_rejected_cooldown_days": rejected_cooldown_days,
            },
        )
        if not isinstance(result, dict):
            raise SupabaseStoreError(
                "vulnflow_claim_approval returned an invalid payload"
            )
        return result

    def record_applied_pr(
        self,
        *,
        repo_path: str | None,
        plan_id: str,
        pr_number: int | None,
        pr_url: str | None,
        approval_request_id: str | None = None,
    ) -> dict[str, Any]:
        """Link an opened or reconciled PR number and URL to an approval request."""
        result = self._rpc(
            "vulnflow_record_applied_pr",
            {
                "p_organization_slug": self._org_slug(repo_path, allow_explicit=True),
                "p_repository_key": self._repo_key(repo_path, allow_explicit=True),
                "p_plan_id": plan_id,
                "p_pr_number": pr_number,
                "p_pr_url": pr_url,
                "p_approval_request_id": approval_request_id,
            },
        )
        return result if isinstance(result, dict) else {}

    def transition_approval_status(
        self,
        *,
        approval_request_id: str,
        expected_old_status: str,
        new_status: str,
        merged_sha: str | None = None,
        void_reason: str | None = None,
        rejected_cooldown_days: float = 7.0,
    ) -> dict[str, Any]:
        """Atomically transition an approval status using expected_old_status guard."""
        result = self._rpc(
            "vulnflow_transition_approval_status",
            {
                "p_approval_request_id": approval_request_id,
                "p_expected_old_status": expected_old_status,
                "p_new_status": new_status,
                "p_merged_sha": merged_sha,
                "p_void_reason": void_reason,
                "p_rejected_cooldown_days": rejected_cooldown_days,
            },
        )
        return result if isinstance(result, dict) else {"transitioned": False}

    def list_syncable_approvals(
        self, repo_path: str | None = None
    ) -> list[dict[str, Any]]:
        """List pending/approved approvals to sync against GitHub PRs and TTL."""
        result = self._rpc(
            "vulnflow_list_syncable_approvals",
            {
                "p_organization_slug": self._org_slug(repo_path, allow_explicit=bool(repo_path)),
                "p_repository_key": (
                    self._repo_key(repo_path, allow_explicit=True) if repo_path else None
                ),
            },
        )
        if not isinstance(result, list):
            return []
        return [item for item in result if isinstance(item, dict)]

    def update_plan_lifecycle(
        self,
        *,
        repo_path: str | None,
        plan_id: str,
        lifecycle_status: str,
    ) -> None:
        """Persist per-plan lifecycle status to Supabase."""
        self._rpc(
            "vulnflow_update_plan_lifecycle",
            {
                "p_organization_slug": self._org_slug(repo_path, allow_explicit=True),
                "p_repository_key": self._repo_key(repo_path, allow_explicit=True),
                "p_plan_id": plan_id,
                "p_lifecycle_status": lifecycle_status,
            },
        )

    def get_plan_approval(self, plan_id: str, repo_path: str | None) -> dict[str, Any]:
        """Return the current request and latest decision linked to a plan."""
        result = self._rpc(
            "vulnflow_get_plan_approval",
            {
                "p_organization_slug": self._org_slug(repo_path, allow_explicit=True),
                "p_repository_key": self._repo_key(repo_path, allow_explicit=True),
                "p_plan_id": plan_id,
            },
        )
        return result if isinstance(result, dict) else {}

    def record_decision(
        self,
        *,
        plan_id: str,
        approved: bool,
        reviewer: str,
        reviewer_group: str,
        reason: str,
        repo_path: str | None,
    ) -> dict[str, Any]:
        """Append a decision and atomically recompute the request's aggregate status."""
        result = self._rpc(
            "vulnflow_record_approval_decision",
            {
                "p_organization_slug": self._org_slug(repo_path, allow_explicit=True),
                "p_repository_key": self._repo_key(repo_path, allow_explicit=True),
                "p_plan_id": plan_id,
                "p_approved": approved,
                "p_reviewer": reviewer,
                "p_reviewer_group": reviewer_group.strip().lower() or "security",
                "p_reason": reason,
            },
        )
        if not isinstance(result, dict):
            raise SupabaseStoreError(
                "vulnflow_record_approval_decision returned an invalid payload"
            )
        return result

    _RUN_SUMMARY_SELECT = (
        "external_run_id,status,branch,execution_mode,ecosystem,exit_code,"
        "findings_count,deduped_findings_count,root_cause_count,plans_count,"
        "approved_count,pending_approval_count,fixes_applied,prs_count,prs_summary,"
        "severity_summary,blocking_reason,reconcile_outcome,plan_lifecycles,has_report,"
        "created_at,updated_at,"
        "vulnflow_repositories!inner(repository_key,vulnflow_organizations!inner(slug))"
    )
    _RUN_FALLBACK_SUMMARY_SELECT = (
        "external_run_id,status,created_at,updated_at,"
        "vulnflow_repositories!inner(repository_key,vulnflow_organizations!inner(slug)),"
        "vulnflow_workflow_checkpoints(current_node,status,updated_at),"
        "vulnflow_plan_occurrences(external_plan_id,plan_key,lifecycle_status)"
    )

    @staticmethod
    def _parse_content_range_total(headers: dict[str, str], fallback: int) -> int:
        content_range = headers.get("content-range", "")
        if "/" in content_range:
            total_part = content_range.split("/", 1)[1].strip()
            if total_part.isdigit():
                return int(total_part)
        return fallback

    @staticmethod
    def _sanitize_filter_term(value: str) -> str:
        # Remove PostgREST filter delimiter characters to avoid filter syntax injection.
        return re.sub(r"[(),*\\]", "", value.strip())

    def list_pending(self, repo_path: str | None = None) -> list[dict[str, Any]]:
        """List pending approvals for an organization, optionally scoped to a repository."""
        query = {
            "organization_slug": f"eq.{self._org_slug(repo_path, allow_explicit=bool(repo_path))}",
            "order": "created_at.desc",
        }
        if repo_path:
            query["repository_key"] = (
                f"eq.{self._repo_key(repo_path, allow_explicit=True)}"
            )
        result = self._request("GET", "vulnflow_pending_approvals", query=query)
        if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
            raise SupabaseStoreError("Invalid pending approval list returned by Supabase")
        return result

    def list_pending_summaries(self, repo_path: str | None = None) -> list[dict[str, Any]]:
        """List lightweight pending approval summaries without diffs or rationale."""
        query = {
            "select": (
                "organization_slug,repository_key,approval_request_id,approval_key,"
                "plan_id,target_package,root_cause_id,target_version,current_version,"
                "action,risk_tier,ecosystem,required_groups,satisfied_groups,run_id,created_at"
            ),
            "organization_slug": f"eq.{self._org_slug(repo_path, allow_explicit=bool(repo_path))}",
            "order": "created_at.desc",
        }
        if repo_path:
            query["repository_key"] = (
                f"eq.{self._repo_key(repo_path, allow_explicit=True)}"
            )
        try:
            result = self._request("GET", "vulnflow_pending_approval_summaries", query=query)
        except SupabaseStoreError:
            # Fallback if view migration has not been applied yet; still select only summary cols.
            fallback_query = {
                "select": (
                    "organization_slug,repository_key,approval_request_id,approval_key,"
                    "plan_id,target_package,root_cause_id,target_version,action,risk_tier,"
                    "required_groups,satisfied_groups,created_at"
                ),
                "organization_slug": query["organization_slug"],
                "order": "created_at.desc",
            }
            if repo_path:
                fallback_query["repository_key"] = query["repository_key"]
            result = self._request("GET", "vulnflow_pending_approvals", query=fallback_query)
        if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
            raise SupabaseStoreError("Invalid pending approval summary list returned by Supabase")
        return result

    def get_approval_detail(
        self, plan_id: str, repo_path: str | None = None
    ) -> dict[str, Any] | None:
        """Fetch full approval details (diff, rationale, policy reason, decisions) for one plan."""
        org_slug = self._org_slug(repo_path, allow_explicit=bool(repo_path))
        repo_key = self._repo_key(repo_path, allow_explicit=True) if repo_path else None
        try:
            result = self._rpc(
                "vulnflow_get_approval_detail",
                {
                    "p_organization_slug": org_slug,
                    "p_plan_id": plan_id,
                    "p_repository_key": repo_key,
                },
            )
            if isinstance(result, dict) and result.get("id"):
                return result
        except SupabaseStoreError:
            pass
        # Fallback to single-row query on vulnflow_pending_approvals
        query = {
            "organization_slug": f"eq.{org_slug}",
            "plan_id": f"eq.{plan_id}",
            "limit": "1",
        }
        if repo_key:
            query["repository_key"] = f"eq.{repo_key}"
        rows = self._request("GET", "vulnflow_pending_approvals", query=query)
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            rec = rows[0]
            return {
                "id": str(rec.get("plan_id") or plan_id),
                "approvalRequestId": rec.get("approval_request_id"),
                "repo": rec.get("repository_key") or repo_path or "workspace",
                "targetPackage": rec.get("target_package") or rec.get("root_cause_id") or "unknown",
                "currentVersion": rec.get("current_version") or "unknown",
                "proposedVersion": rec.get("target_version") or "N/A",
                "action": str(rec.get("action") or "BUMP").upper(),
                "riskTier": str(rec.get("risk_tier") or "REVIEW").upper(),
                "ecosystem": rec.get("ecosystem"),
                "reason": rec.get("policy_reason") or "Requires human security review.",
                "rationale": rec.get("rationale") or "",
                "diff": rec.get("diff") or "",
                "requiredGroups": rec.get("required_groups") or [],
                "satisfiedGroups": rec.get("satisfied_groups") or [],
                "decisions": [],
                "createdAt": rec.get("created_at"),
            }
        return None

    def count_pending_runs(self, repo_path: str | None = None) -> int:
        """Return count of pending_approval runs without fetching checkpoint payloads."""
        org_slug = self._org_slug(repo_path, allow_explicit=bool(repo_path))
        repo_key = self._repo_key(repo_path, allow_explicit=True) if repo_path else None
        try:
            result = self._rpc(
                "vulnflow_count_pending_runs",
                {"p_organization_slug": org_slug, "p_repository_key": repo_key},
            )
            if isinstance(result, int):
                return max(0, result)
        except SupabaseStoreError:
            pass
        query: dict[str, str] = {
            "select": "external_run_id",
            "status": "eq.pending_approval",
            "vulnflow_repositories.vulnflow_organizations.slug": f"eq.{org_slug}",
            "limit": "1",
        }
        if repo_key:
            query["vulnflow_repositories.repository_key"] = f"eq.{repo_key}"
        data, headers = self._request_raw(
            "GET",
            "vulnflow_runs",
            query=query,
            extra_headers={"Prefer": "count=exact"},
        )
        fallback_len = len(data) if isinstance(data, list) else 0
        return self._parse_content_range_total(headers, fallback_len)

    @staticmethod
    def _parse_iso_ms(value: Any) -> float:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value) * 1000.0 if value < 10_000_000_000 else float(value)
        if not isinstance(value, str) or not value.strip():
            return 0.0
        text = value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return 0.0
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.timestamp() * 1000.0

    @staticmethod
    def _infer_exit_code(status: str) -> int | None:
        normalized = (status or "").strip().lower()
        if normalized in {"queued", "running"}:
            return None
        if normalized == "pending_approval":
            return 10
        if normalized == "blocked":
            return 20
        if normalized == "failed_verification":
            return 30
        if normalized in {"error", "failed"}:
            return 1
        return 0

    @classmethod
    def _normalize_run_row(cls, row: dict[str, Any]) -> dict[str, Any] | None:
        run_id = str(row.get("external_run_id") or "").strip()
        if not run_id:
            return None

        repo_rel = row.get("vulnflow_repositories")
        repo_key = ""
        if isinstance(repo_rel, dict):
            repo_key = str(repo_rel.get("repository_key") or "").strip()

        cp_raw = row.get("vulnflow_workflow_checkpoints")
        checkpoint: dict[str, Any] = {}
        if isinstance(cp_raw, dict):
            checkpoint = cp_raw
        elif isinstance(cp_raw, list) and cp_raw and isinstance(cp_raw[0], dict):
            checkpoint = cp_raw[0]

        cp_state_raw = checkpoint.get("state")
        cp_state: dict[str, Any] = cp_state_raw if isinstance(cp_state_raw, dict) else {}

        occ_raw = row.get("vulnflow_plan_occurrences")
        occurrences = [item for item in occ_raw if isinstance(item, dict)] if isinstance(occ_raw, list) else []

        terminal_status = str(
            cp_state.get("terminal_status")
            or checkpoint.get("status")
            or row.get("status")
            or "unknown"
        )
        raw_exit_code = cp_state.get("exit_code")
        exit_code = (
            None
            if terminal_status in {"queued", "running"}
            else (raw_exit_code if isinstance(raw_exit_code, int) else cls._infer_exit_code(terminal_status))
        )

        # Prefer durable repository_key (e.g. owner/repo) over ephemeral CI runner path
        effective_repo = repo_key or str(cp_state.get("repo_path") or "workspace")

        if cp_state:
            sanitized_findings = []
            for finding in cp_state.get("findings") or []:
                if isinstance(finding, dict):
                    item = dict(finding)
                    item["raw_ref"] = ""
                    item["metadata"] = {}
                    sanitized_findings.append(item)
            sanitized_deduped = []
            for finding in cp_state.get("deduped_findings") or []:
                if isinstance(finding, dict):
                    item = dict(finding)
                    item["raw_ref"] = ""
                    item["metadata"] = {}
                    sanitized_deduped.append(item)
            plans = [p for p in (cp_state.get("plans") or []) if isinstance(p, dict)]
            approved_plans = [p for p in (cp_state.get("approved_plans") or []) if isinstance(p, dict)]
            rejected_plans = [p for p in (cp_state.get("rejected_plans") or []) if isinstance(p, dict)]
            pending_plans = [p for p in (cp_state.get("pending_approval_plans") or []) if isinstance(p, dict)]
            prs = [pr for pr in (cp_state.get("pull_requests") or []) if isinstance(pr, dict)]
            evidence_snapshot: dict[str, Any] = {
                **cp_state,
                "run_id": run_id,
                "repo_path": effective_repo,
                "findings": sanitized_findings,
                "deduped_findings": sanitized_deduped,
                "plans": plans,
                "approved_plans": approved_plans,
                "rejected_plans": rejected_plans,
                "pending_approval_plans": pending_plans,
                "pull_requests": prs,
                "exit_code": exit_code,
                "terminal_status": terminal_status,
            }
            findings_count = len(sanitized_findings) or int(cp_state.get("findings_count") or 0)
        else:
            plans = [
                dict(occ["plan_snapshot"])
                for occ in occurrences
                if isinstance(occ.get("plan_snapshot"), dict)
            ]
            for occ, plan in zip(occurrences, plans):
                if occ.get("lifecycle_status"):
                    plan.setdefault("lifecycle_status", occ["lifecycle_status"])
                if occ.get("plan_key"):
                    plan.setdefault("plan_key", occ["plan_key"])
            pending_plans = list(plans) if terminal_status == "pending_approval" else []
            approved_plans = []
            rejected_plans = []
            prs = []
            findings_count = 0
            evidence_snapshot = {
                "run_id": run_id,
                "repo_path": effective_repo,
                "scanner": "trivy",
                "mode": "pr",
                "ecosystem": "npm",
                "findings": [],
                "deduped_findings": [],
                "root_cause_groups": [],
                "plans": plans,
                "approved_plans": approved_plans,
                "rejected_plans": rejected_plans,
                "pending_approval_plans": pending_plans,
                "patches": [],
                "test_results": [],
                "pull_requests": [],
                "verification_results": [],
                "audit_events": [],
                "blocking_reason": (
                    f"{len(pending_plans)} remediation plan(s) awaiting human review."
                    if terminal_status == "pending_approval" and pending_plans
                    else None
                ),
                "exit_code": exit_code,
                "terminal_status": terminal_status,
            }

        occ_by_plan_id = {
            str(occ.get("external_plan_id")): occ
            for occ in occurrences
            if occ.get("external_plan_id")
        }
        plan_summaries = []
        plan_lifecycles: dict[str, str] = {}
        for plan in plans:
            pid = str(plan.get("id") or "")
            occ = occ_by_plan_id.get(pid) or {}
            lifecycle = str(occ.get("lifecycle_status") or plan.get("lifecycle_status") or "proposed")
            if pid:
                plan_lifecycles[pid] = lifecycle
            plan_summaries.append(
                {
                    "id": pid,
                    "plan_key": occ.get("plan_key") or plan.get("plan_key"),
                    "fingerprint": plan.get("fingerprint"),
                    "target_package": plan.get("target_package"),
                    "lifecycle_status": lifecycle,
                    "reconcile_outcome": plan.get("reconcile_outcome"),
                    "pr_number": plan.get("existing_pr_number"),
                    "pr_url": plan.get("existing_pr_url"),
                }
            )

        created_ms = cls._parse_iso_ms(row.get("created_at") or checkpoint.get("updated_at"))
        updated_ms = cls._parse_iso_ms(row.get("updated_at") or checkpoint.get("updated_at") or row.get("created_at"))
        severity_summary: dict[str, int] = {}
        for f in evidence_snapshot.get("findings") or evidence_snapshot.get("deduped_findings") or []:
            if isinstance(f, dict):
                sev = str(f.get("severity") or "unknown").lower()
                severity_summary[sev] = severity_summary.get(sev, 0) + 1
        branch = None
        if prs and isinstance(prs[0], dict):
            branch = prs[0].get("branch")
        if not branch:
            branches = evidence_snapshot.get("created_branches") or []
            if isinstance(branches, list) and branches:
                branch = str(branches[0])
        return {
            "run_id": run_id,
            "terminal_status": terminal_status,
            "reconcile_outcome": evidence_snapshot.get("reconcile_outcome"),
            "reconcile_outcomes": evidence_snapshot.get("reconcile_outcomes") or {},
            "plan_lifecycles": plan_lifecycles,
            "plans": plan_summaries,
            "exit_code": exit_code,
            "repo_path": effective_repo,
            "branch": branch,
            "mode": evidence_snapshot.get("mode", "pr"),
            "ecosystem": evidence_snapshot.get("ecosystem"),
            "findings_count": findings_count,
            "deduped_findings_count": len(evidence_snapshot.get("deduped_findings") or []) or findings_count,
            "root_cause_count": len(evidence_snapshot.get("root_cause_groups") or []),
            "plans_count": len(plans),
            "approved_count": len(approved_plans),
            "pending_count": len(pending_plans),
            "fixes_applied": len(evidence_snapshot.get("patches") or []),
            "prs_count": len(prs),
            "prs": prs,
            "severity_summary": severity_summary,
            "blocking_reason": evidence_snapshot.get("blocking_reason"),
            "has_report": terminal_status not in {"queued", "running"},
            "created_at": created_ms,
            "updated_at": updated_ms,
            "evidence_snapshot": evidence_snapshot,
        }

    @classmethod
    def _normalize_run_summary(cls, row: dict[str, Any]) -> dict[str, Any] | None:
        """Normalize a Supabase run row or summary view row without returning evidence_snapshot."""
        run_id = str(row.get("external_run_id") or row.get("run_id") or "").strip()
        if not run_id:
            return None

        repo_rel = row.get("vulnflow_repositories")
        repo_key = str(row.get("repository_key") or "").strip()
        if not repo_key and isinstance(repo_rel, dict):
            repo_key = str(repo_rel.get("repository_key") or "").strip()

        cp_raw = row.get("vulnflow_workflow_checkpoints")
        checkpoint: dict[str, Any] = {}
        if isinstance(cp_raw, dict):
            checkpoint = cp_raw
        elif isinstance(cp_raw, list) and cp_raw and isinstance(cp_raw[0], dict):
            checkpoint = cp_raw[0]
        cp_state_raw = checkpoint.get("state")
        cp_state: dict[str, Any] = cp_state_raw if isinstance(cp_state_raw, dict) else {}

        occ_raw = row.get("vulnflow_plan_occurrences")
        occurrences = [item for item in occ_raw if isinstance(item, dict)] if isinstance(occ_raw, list) else []

        terminal_status = str(
            row.get("terminal_status")
            or cp_state.get("terminal_status")
            or checkpoint.get("status")
            or row.get("status")
            or "unknown"
        )
        raw_exit = row.get("exit_code")
        if raw_exit is None:
            raw_exit = cp_state.get("exit_code")
        exit_code = (
            None
            if terminal_status in {"queued", "running"}
            else (raw_exit if isinstance(raw_exit, int) else cls._infer_exit_code(terminal_status))
        )
        effective_repo = repo_key or str(cp_state.get("repo_path") or row.get("repo_path") or "workspace")

        prs_raw = row.get("prs") if row.get("prs") is not None else row.get("prs_summary")
        if prs_raw is None:
            prs_raw = cp_state.get("pull_requests") or []
        prs = [
            {
                k: pr.get(k)
                for k in ("title", "branch", "pr_url", "status")
                if pr.get(k) is not None
            }
            for pr in (prs_raw if isinstance(prs_raw, list) else [])
            if isinstance(pr, dict)
        ]

        plan_lifecycles_raw = row.get("plan_lifecycles")
        plan_lifecycles: dict[str, str] = (
            dict(plan_lifecycles_raw) if isinstance(plan_lifecycles_raw, dict) else {}
        )
        if not plan_lifecycles:
            for occ in occurrences:
                pid = str(occ.get("external_plan_id") or "")
                if pid:
                    plan_lifecycles[pid] = str(occ.get("lifecycle_status") or "proposed")

        if cp_state:
            findings_list = [f for f in (cp_state.get("findings") or []) if isinstance(f, dict)]
            deduped_list = [f for f in (cp_state.get("deduped_findings") or []) if isinstance(f, dict)]
            plans_list = [p for p in (cp_state.get("plans") or []) if isinstance(p, dict)]
            approved_list = [p for p in (cp_state.get("approved_plans") or []) if isinstance(p, dict)]
            pending_list = [p for p in (cp_state.get("pending_approval_plans") or []) if isinstance(p, dict)]
            severity_summary: dict[str, int] = {}
            for f in findings_list or deduped_list:
                sev = str(f.get("severity") or "unknown").lower()
                severity_summary[sev] = severity_summary.get(sev, 0) + 1
            findings_count = len(findings_list) or int(cp_state.get("findings_count") or 0)
            deduped_count = len(deduped_list) or int(cp_state.get("deduped_findings_count") or findings_count)
            root_cause_count = len(cp_state.get("root_cause_groups") or [])
            plans_count = len(plans_list)
            approved_count = len(approved_list)
            pending_count = len(pending_list)
            fixes_applied = len(cp_state.get("patches") or [])
            prs_count = len(prs)
            for p in plans_list:
                pid = str(p.get("id") or "")
                if pid and pid not in plan_lifecycles:
                    plan_lifecycles[pid] = str(p.get("lifecycle_status") or "proposed")
        else:
            findings_count = int(row.get("findings_count") or 0)
            deduped_count = int(row.get("deduped_findings_count") or findings_count)
            root_cause_count = int(row.get("root_cause_count") or 0)
            plans_count = int(row.get("plans_count") or len(occurrences))
            approved_count = int(row.get("approved_count") or 0)
            raw_pending = row.get("pending_count")
            if raw_pending is None:
                raw_pending = row.get("pending_approval_count")
            pending_count = (
                int(raw_pending)
                if raw_pending is not None
                else (len(occurrences) if terminal_status == "pending_approval" else 0)
            )
            fixes_applied = int(row.get("fixes_applied") or 0)
            prs_count = int(row.get("prs_count") or len(prs))
            sev_raw = row.get("severity_summary")
            severity_summary = dict(sev_raw) if isinstance(sev_raw, dict) else {}

        branch = row.get("branch")
        if not branch and prs:
            branch = prs[0].get("branch")
        if not branch and cp_state:
            branches = cp_state.get("created_branches") or []
            if isinstance(branches, list) and branches:
                branch = str(branches[0])

        created_ms = cls._parse_iso_ms(row.get("created_at") or checkpoint.get("updated_at"))
        updated_ms = cls._parse_iso_ms(row.get("updated_at") or checkpoint.get("updated_at") or row.get("created_at"))
        has_report = row.get("has_report")
        if has_report is None:
            has_report = terminal_status not in {"queued", "running"}

        return {
            "run_id": run_id,
            "repo_path": effective_repo,
            "branch": branch,
            "terminal_status": terminal_status,
            "exit_code": exit_code,
            "mode": row.get("mode") or row.get("execution_mode") or cp_state.get("mode") or "pr",
            "ecosystem": row.get("ecosystem") or cp_state.get("ecosystem"),
            "findings_count": findings_count,
            "deduped_findings_count": deduped_count,
            "root_cause_count": root_cause_count,
            "plans_count": plans_count,
            "approved_count": approved_count,
            "pending_count": pending_count,
            "fixes_applied": fixes_applied,
            "prs_count": prs_count,
            "prs": prs,
            "severity_summary": severity_summary,
            "blocking_reason": row.get("blocking_reason") or cp_state.get("blocking_reason"),
            "reconcile_outcome": row.get("reconcile_outcome") or cp_state.get("reconcile_outcome"),
            "plan_lifecycles": plan_lifecycles,
            "has_report": bool(has_report),
            "created_at": created_ms,
            "updated_at": updated_ms,
        }

    @staticmethod
    def _apply_status_filter(query: dict[str, str], status: str | None, *, status_col: str = "status") -> None:
        if not status or status.lower() == "all":
            return
        norm = status.strip().lower()
        mapping = {
            "completed": "in.(completed,verified)",
            "verified": "eq.verified",
            "pending_approval": "eq.pending_approval",
            "awaiting_review": "eq.pending_approval",
            "blocked": "in.(blocked,blocked_policy)",
            "active": "in.(queued,running)",
            "failed": "in.(failed,error,failed_verification)",
            "failed_verification": "eq.failed_verification",
        }
        if norm in mapping:
            query[status_col] = mapping[norm]
        elif re.fullmatch(r"[a-z0-9_]+", norm):
            query[status_col] = f"eq.{norm}"

    def list_runs_paginated(
        self,
        *,
        limit: int = 10,
        offset: int = 0,
        repo_path: str | None = None,
        repo_filter: str | None = None,
        status: str | None = None,
        query_text: str | None = None,
    ) -> dict[str, Any]:
        """Fetch one paginated slice of lightweight run summaries with server-side filtering and total count."""
        org_slug = self._org_slug(repo_path, allow_explicit=bool(repo_path))
        safe_limit = min(max(1, limit), 100)
        safe_offset = max(0, offset)
        clean_query = self._sanitize_filter_term(query_text or "")
        clean_repo_filter = self._sanitize_filter_term(repo_filter or "")
        summary_schema_available = time.monotonic() >= self._summary_schema_missing_until

        if summary_schema_available and (clean_query or clean_repo_filter):
            view_query: dict[str, str] = {
                "select": (
                    "organization_slug,repository_key,run_id,terminal_status,branch,mode,"
                    "ecosystem,exit_code,findings_count,deduped_findings_count,root_cause_count,"
                    "plans_count,approved_count,pending_count,fixes_applied,prs_count,prs,"
                    "severity_summary,blocking_reason,reconcile_outcome,plan_lifecycles,"
                    "has_report,created_at,updated_at"
                ),
                "organization_slug": f"eq.{org_slug}",
                "order": "updated_at.desc,created_at.desc",
                "limit": str(safe_limit),
                "offset": str(safe_offset),
            }
            if repo_path:
                view_query["repository_key"] = f"eq.{self._repo_key(repo_path, allow_explicit=True)}"
            elif clean_repo_filter:
                view_query["repository_key"] = f"ilike.*{clean_repo_filter}*"
            self._apply_status_filter(view_query, status, status_col="terminal_status")
            if clean_query:
                view_query["or"] = (
                    f"(run_id.ilike.*{clean_query}*,repository_key.ilike.*{clean_query}*,branch.ilike.*{clean_query}*)"
                )
            try:
                raw_rows, headers = self._request_raw(
                    "GET",
                    "vulnflow_run_summaries",
                    query=view_query,
                    extra_headers={"Prefer": "count=exact"},
                )
                if isinstance(raw_rows, list):
                    runs = [
                        item
                        for row in raw_rows
                        if isinstance(row, dict) and (item := self._normalize_run_summary(row)) is not None
                    ]
                    total = self._parse_content_range_total(headers, len(runs) + safe_offset)
                    return {"runs": runs, "total": total}
            except SupabaseStoreError as exc:
                self._summary_schema_missing_until = time.monotonic() + 300.0
                logger.warning(
                    "vulnflow_run_summaries query unavailable (%s); apply migration 202612070001_run_summaries_and_realtime.sql",
                    exc,
                )

        base_query: dict[str, str] = {
            "select": self._RUN_SUMMARY_SELECT if summary_schema_available else self._RUN_FALLBACK_SUMMARY_SELECT,
            "vulnflow_repositories.vulnflow_organizations.slug": f"eq.{org_slug}",
            "order": "updated_at.desc,created_at.desc",
            "limit": str(safe_limit),
            "offset": str(safe_offset),
        }
        if repo_path:
            base_query["vulnflow_repositories.repository_key"] = (
                f"eq.{self._repo_key(repo_path, allow_explicit=True)}"
            )
        elif clean_repo_filter:
            base_query["vulnflow_repositories.repository_key"] = f"ilike.*{clean_repo_filter}*"
        self._apply_status_filter(base_query, status, status_col="status")
        if clean_query:
            base_query["external_run_id"] = f"ilike.*{clean_query}*"

        try:
            raw_rows, headers = self._request_raw(
                "GET",
                "vulnflow_runs",
                query=base_query,
                extra_headers={"Prefer": "count=exact"},
            )
        except SupabaseStoreError as exc:
            if not summary_schema_available:
                raise
            self._summary_schema_missing_until = time.monotonic() + 300.0
            logger.warning(
                "Summary column select unavailable (%s); using fallback select. Apply migration 202612070001_run_summaries_and_realtime.sql",
                exc,
            )
            fallback_query = {**base_query, "select": self._RUN_FALLBACK_SUMMARY_SELECT}
            raw_rows, headers = self._request_raw(
                "GET",
                "vulnflow_runs",
                query=fallback_query,
                extra_headers={"Prefer": "count=exact"},
            )

        if not isinstance(raw_rows, list):
            raise SupabaseStoreError("Invalid run list returned by Supabase")
        runs = [
            item
            for row in raw_rows
            if isinstance(row, dict) and (item := self._normalize_run_summary(row)) is not None
        ]
        total = self._parse_content_range_total(headers, len(runs) + safe_offset)
        return {"runs": runs, "total": total}

    def list_runs(
        self,
        limit: int = 20,
        repo_path: str | None = None,
        *,
        include_evidence: bool = False,
    ) -> list[dict[str, Any]]:
        """List runs stored in Supabase for the configured organization."""
        org_slug = self._org_slug(repo_path, allow_explicit=bool(repo_path))
        target_limit = max(1, limit)
        page_size = min(target_limit, 20)

        def _fetch_rows(select_clause: str) -> list[dict[str, Any]]:
            collected: list[dict[str, Any]] = []
            offset = 0
            while len(collected) < target_limit:
                batch_limit = min(page_size, target_limit - len(collected))
                query: dict[str, str] = {
                    "select": select_clause,
                    "vulnflow_repositories.vulnflow_organizations.slug": f"eq.{org_slug}",
                    "order": "updated_at.desc,created_at.desc",
                    "limit": str(batch_limit),
                }
                if offset > 0:
                    query["offset"] = str(offset)
                if repo_path:
                    query["vulnflow_repositories.repository_key"] = (
                        f"eq.{self._repo_key(repo_path, allow_explicit=True)}"
                    )
                result = self._request("GET", "vulnflow_runs", query=query)
                if not isinstance(result, list):
                    raise SupabaseStoreError("Invalid run list returned by Supabase")
                batch = [row for row in result if isinstance(row, dict)]
                collected.extend(batch)
                if len(batch) < batch_limit:
                    break
                offset += len(batch)
            return collected

        if include_evidence:
            full_select = (
                "external_run_id,status,created_at,updated_at,"
                "vulnflow_repositories!inner(repository_key,vulnflow_organizations!inner(slug)),"
                "vulnflow_workflow_checkpoints(current_node,status,state,updated_at),"
                "vulnflow_plan_occurrences(external_plan_id,plan_key,lifecycle_status)"
            )
            try:
                raw_rows = _fetch_rows(full_select)
            except SupabaseStoreError as exc:
                logger.warning("Full Supabase run list failed (%s); retrying summary query", exc)
                raw_rows = _fetch_rows(self._RUN_FALLBACK_SUMMARY_SELECT)
            runs: list[dict[str, Any]] = []
            for row in raw_rows:
                normalized = self._normalize_run_row(row)
                if normalized is not None:
                    runs.append(normalized)
            return runs

        try:
            raw_rows = _fetch_rows(self._RUN_SUMMARY_SELECT)
        except SupabaseStoreError as exc:
            logger.warning("Summary Supabase run list failed (%s); retrying fallback summary query", exc)
            raw_rows = _fetch_rows(self._RUN_FALLBACK_SUMMARY_SELECT)

        runs = []
        for row in raw_rows:
            normalized = self._normalize_run_summary(row)
            if normalized is not None:
                runs.append(normalized)
        return runs

    def get_metrics_runs(self, limit: int = 500, repo_path: str | None = None) -> list[dict[str, Any]]:
        """Fetch lightweight metrics-projected run payloads without raw findings or patch diffs."""
        org_slug = self._org_slug(repo_path, allow_explicit=bool(repo_path))
        try:
            result = self._rpc(
                "vulnflow_get_metrics_runs",
                {"p_organization_slug": org_slug, "p_limit": min(max(1, limit), 5000)},
            )
            if isinstance(result, list):
                return [item for item in result if isinstance(item, dict)]
        except SupabaseStoreError as exc:
            logger.warning("vulnflow_get_metrics_runs RPC unavailable (%s); falling back", exc)
        return self.list_runs(limit=limit, repo_path=repo_path, include_evidence=True)

    def get_run_section(
        self,
        run_id: str,
        section: str,
        *,
        offset: int = 0,
        limit: int = 10,
        severity: str | None = None,
        repo_path: str | None = None,
    ) -> dict[str, Any] | None:
        """Fetch a single on-demand section slice of a run directly from Supabase."""
        org_slug = self._org_slug(repo_path, allow_explicit=bool(repo_path))
        if time.monotonic() >= self._section_rpc_missing_until:
            try:
                result = self._rpc(
                    "vulnflow_get_run_section",
                    {
                        "p_organization_slug": org_slug,
                        "p_run_id": run_id,
                        "p_section": section,
                        "p_offset": max(0, offset),
                        "p_limit": min(max(1, limit), 200),
                        "p_severity": severity or None,
                    },
                )
                if isinstance(result, dict):
                    if section == "overview":
                        for ts_field in ("created_at", "updated_at"):
                            if isinstance(result.get(ts_field), str):
                                result[ts_field] = self._parse_iso_ms(result[ts_field])
                    return result
                if result is None:
                    return None
            except SupabaseStoreError as exc:
                self._section_rpc_missing_until = time.monotonic() + 300.0
                logger.warning(
                    "vulnflow_get_run_section RPC unavailable (%s); using get_run fallback. Apply migration 202612070001_run_summaries_and_realtime.sql",
                    exc,
                )

        run_data = self.get_run(run_id, repo_path=repo_path)
        if run_data is None:
            return None
        from vulnflow.store.run_store import slice_run_section

        return slice_run_section(
            run_data,
            section,
            offset=offset,
            limit=limit,
            severity=severity,
        )

    def get_run(self, run_id: str, repo_path: str | None = None) -> dict[str, Any] | None:
        """Fetch a single run and its checkpoint snapshot from Supabase by external_run_id."""
        org_slug = self._org_slug(repo_path, allow_explicit=bool(repo_path))
        query: dict[str, str] = {
            "select": (
                "external_run_id,status,created_at,updated_at,"
                "vulnflow_repositories!inner(repository_key,vulnflow_organizations!inner(slug)),"
                "vulnflow_workflow_checkpoints(current_node,status,state,updated_at),"
                "vulnflow_plan_occurrences(external_plan_id,plan_key,lifecycle_status,plan_snapshot)"
            ),
            "external_run_id": f"eq.{run_id}",
            "vulnflow_repositories.vulnflow_organizations.slug": f"eq.{org_slug}",
            "order": "updated_at.desc",
            "limit": "1",
        }
        result = self._request("GET", "vulnflow_runs", query=query)
        if not isinstance(result, list):
            raise SupabaseStoreError("Invalid run payload returned by Supabase")
        if not result or not isinstance(result[0], dict):
            return None
        return self._normalize_run_row(result[0])

    def save_checkpoint(self, state: VulnFlowState) -> None:
        """Upsert the latest serialized checkpoint for one workflow run."""
        self._rpc(
            "vulnflow_save_checkpoint",
            {
                "p_organization_slug": self.config.organization_slug,
                "p_repository_key": self._repo_key(state.repo_path),
                "p_run_id": state.run_id,
                "p_status": state.terminal_status,
                "p_current_node": state.current_node,
                "p_state": redact_structure(state.to_dict()),
            },
        )

    def load_checkpoint(
        self, repo_path: str | None, run_id: str | None = None
    ) -> dict[str, Any] | None:
        """Load a specific or the latest resumable checkpoint for a repository."""
        result = self._rpc(
            "vulnflow_load_checkpoint",
            {
                "p_organization_slug": self._org_slug(repo_path, allow_explicit=True),
                "p_repository_key": self._repo_key(repo_path, allow_explicit=True),
                "p_run_id": run_id,
            },
        )
        if isinstance(result, dict):
            state = result.get("state", result)
            return state if isinstance(state, dict) else None
        return None

    def get_enrichment_cache(
        self, repo_path: str | None, cache_keys: list[str]
    ) -> dict[str, dict[str, Any]]:
        """Load several plan-enrichment entries in one database call."""
        if not cache_keys:
            return {}
        result = self._rpc(
            "vulnflow_get_enrichment_cache",
            {
                "p_organization_slug": self.config.organization_slug,
                "p_repository_key": self._repo_key(repo_path),
                "p_cache_keys": list(dict.fromkeys(cache_keys)),
            },
        )
        if not isinstance(result, list):
            return {}
        return {
            str(item["cache_key"]): item
            for item in result
            if isinstance(item, dict)
            and item.get("cache_key")
            and isinstance(item.get("enrichment"), dict)
        }

    def save_enrichment_cache(
        self,
        repo_path: str | None,
        entries: list[dict[str, Any]],
    ) -> None:
        """Upsert structured enrichment records for reuse by future runs."""
        if not entries:
            return
        self._rpc(
            "vulnflow_save_enrichment_cache",
            {
                "p_organization_slug": self.config.organization_slug,
                "p_repository_key": self._repo_key(repo_path),
                "p_entries": entries,
            },
        )

    def check_approver(
        self,
        *,
        email: str,
        approver_group: str = "security",
        repo_path: str | None = None,
    ) -> bool | None:
        """Check DB approver directory; returns None when org has no DB approvers configured."""
        result = self._rpc(
            "vulnflow_check_approver",
            {
                "p_organization_slug": self._org_slug(repo_path, allow_explicit=bool(repo_path)),
                "p_email": email.strip().lower(),
                "p_approver_group": (approver_group or "security").strip().lower(),
            },
        )
        if not isinstance(result, dict):
            return None
        if not result.get("configured", False):
            return None
        return bool(result.get("authorized", False))

    def is_email_token_consumed(self, jti: str) -> bool:
        """Check whether an email approval token JTI has already been consumed in Supabase."""
        if not jti:
            return False
        result = self._rpc(
            "vulnflow_is_email_token_consumed",
            {"p_jti": jti},
        )
        return bool(result)

    def consume_email_token(
        self,
        *,
        jti: str,
        exp: int,
        run_id: str | None = None,
        consumed_by_email: str | None = None,
    ) -> bool:
        """Atomically mark an email token JTI consumed; returns False if already used."""
        if not jti:
            return False
        expires_iso = datetime.fromtimestamp(exp, tz=UTC).isoformat()
        result = self._rpc(
            "vulnflow_consume_email_token",
            {
                "p_jti": jti,
                "p_run_id": run_id,
                "p_expires_at": expires_iso,
                "p_consumed_by_email": consumed_by_email,
            },
        )
        if isinstance(result, dict):
            return bool(result.get("consumed", False))
        return False


def should_raise(store: SupabaseStore) -> bool:
    """Whether a remote persistence failure must stop the workflow."""
    return store.config.required


def log_or_raise(store: SupabaseStore, operation: str, exc: Exception) -> None:
    """Apply the configured strict/fallback behavior consistently."""
    if should_raise(store):
        raise SupabaseStoreError(
            f"Required Supabase operation '{operation}' failed: {exc}"
        ) from exc
    logger.warning(
        "Supabase %s failed; using local persistence fallback: %s", operation, exc
    )
