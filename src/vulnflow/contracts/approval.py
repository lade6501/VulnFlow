"""Pydantic request and response contracts for the approval API."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ApprovalApiModel(BaseModel):
    """Strict base model shared by approval API contracts."""

    model_config = ConfigDict(
        extra="forbid", populate_by_name=True, str_strip_whitespace=True
    )


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CONSUMED = "consumed"
    VOID = "void"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"


class ApprovalDecisionRequest(ApprovalApiModel):
    """A reviewer's decision for one remediation plan occurrence."""

    approved: bool = True
    reviewer: str = Field(default="security-lead", min_length=1, max_length=320)
    reviewer_group: str = Field(default="security", min_length=1, max_length=100)
    reason: str = Field(default="Approved via API", min_length=1, max_length=4000)
    repo_path: str = Field(default=".", min_length=1, max_length=2000)
    resume: bool = True

    @model_validator(mode="before")
    @classmethod
    def _require_explicit_rejection_reason(cls, data: Any) -> Any:
        if isinstance(data, dict) and data.get("approved") is False:
            raw_reason = data.get("reason")
            if not isinstance(raw_reason, str) or not raw_reason.strip():
                raise ValueError("A rejection message (reason) is required")
        return data


class BatchApprovalDecisionRequest(ApprovalDecisionRequest):
    """A reviewer's batch decision for a coupled or multi-plan bundle."""

    plan_ids: list[str] = Field(min_length=1, max_length=200, alias="planIds")
    run_id: str | None = Field(default=None, alias="runId")


class PendingApprovalResponse(ApprovalApiModel):
    """One remediation proposal currently awaiting human review."""

    id: str
    approval_request_id: str | None = Field(default=None, alias="approvalRequestId")
    repo: str
    target_package: str = Field(alias="targetPackage")
    display_title: str | None = Field(default=None, alias="displayTitle")
    file_path: str | None = Field(default=None, alias="filePath")
    current_version: str = Field(alias="currentVersion")
    proposed_version: str = Field(alias="proposedVersion")
    action: str
    risk_tier: str = Field(alias="riskTier")
    ecosystem: str | None = None
    reason: str
    rationale: str = ""
    diff: str = ""
    required_groups: list[str] = Field(default_factory=list, alias="requiredGroups")
    satisfied_groups: list[str] = Field(default_factory=list, alias="satisfiedGroups")
    coupled_plan_ids: list[str] = Field(default_factory=list, alias="coupledPlanIds")
    coupled_packages: list[str] = Field(default_factory=list, alias="coupledPackages")
    shared_dependencies: list[str] = Field(default_factory=list, alias="sharedDependencies")
    coupled_reason: str | None = Field(default=None, alias="coupledReason")
    created_at: str | None = Field(default=None, alias="createdAt")


class PendingApprovalListResponse(ApprovalApiModel):
    plans: list[PendingApprovalResponse] = Field(default_factory=list)
    supabase_status: Literal["checked", "unavailable", "not_configured"] = "not_configured"
    organization_slug: str | None = None
    recorded_pending_runs: int = Field(default=0, ge=0)


class PendingApprovalSummaryItem(ApprovalApiModel):
    """Lightweight pending approval summary without diff or rationale prose."""

    id: str
    approval_request_id: str | None = Field(default=None, alias="approvalRequestId")
    repo: str
    run_id: str | None = Field(default=None, alias="runId")
    target_package: str = Field(alias="targetPackage")
    display_title: str | None = Field(default=None, alias="displayTitle")
    file_path: str | None = Field(default=None, alias="filePath")
    current_version: str = Field(alias="currentVersion")
    proposed_version: str = Field(alias="proposedVersion")
    action: str
    risk_tier: str = Field(alias="riskTier")
    ecosystem: str | None = None
    required_groups: list[str] = Field(default_factory=list, alias="requiredGroups")
    satisfied_groups: list[str] = Field(default_factory=list, alias="satisfiedGroups")
    coupled_plan_ids: list[str] = Field(default_factory=list, alias="coupledPlanIds")
    coupled_packages: list[str] = Field(default_factory=list, alias="coupledPackages")
    shared_dependencies: list[str] = Field(default_factory=list, alias="sharedDependencies")
    coupled_reason: str | None = Field(default=None, alias="coupledReason")
    created_at: str | None = Field(default=None, alias="createdAt")


class PendingApprovalSummaryListResponse(ApprovalApiModel):
    plans: list[PendingApprovalSummaryItem] = Field(default_factory=list)
    count: int = Field(default=0, ge=0)
    supabase_status: Literal["checked", "unavailable", "not_configured"] = "not_configured"
    organization_slug: str | None = None
    recorded_pending_runs: int = Field(default=0, ge=0)


class ApprovalDecisionHistoryItem(ApprovalApiModel):
    reviewer: str
    reviewer_group: str = Field(alias="reviewerGroup")
    approved: bool
    reason: str
    created_at: str | None = Field(default=None, alias="createdAt")


class PendingApprovalDetailResponse(PendingApprovalResponse):
    """Detailed approval payload fetched on demand when a reviewer opens/expands a plan."""

    run_id: str | None = Field(default=None, alias="runId")
    status: str = "pending"
    decisions: list[ApprovalDecisionHistoryItem] = Field(default_factory=list)


class ApprovalDecisionResponse(ApprovalApiModel):
    """Aggregate approval status after recording one reviewer decision."""

    plan_id: str
    approved: bool
    status: ApprovalStatus
    reviewer: str
    reviewer_group: str
    reason: str
    run_id: str | None = None
    terminal_status: str | None = None
    prs_opened: int | None = Field(default=None, ge=0)
    resume_mode: str | None = None
    workflow_dispatch: dict[str, Any] | None = None
