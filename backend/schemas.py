"""Pydantic request/response models: the API contract for the frontend.

Every request model forbids unknown fields and bounds string lengths so that
malformed input is rejected with HTTP 422 before it reaches the firewall.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints
from typing_extensions import Annotated

DEFAULT_USER = "demo-user"

UserId = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=64,
                      pattern=r"^[A-Za-z0-9_.-]+$"),
]
def _encodable(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("text contains invalid characters") from None
    return value


NonEmptyText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ----------------------------------------------------------------- requests
class ScanRequest(_Strict):
    text: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1,
                                           max_length=20000), AfterValidator(_encodable)]


class TaskRequest(_Strict):
    task: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1,
                                           max_length=2000), AfterValidator(_encodable)]
    user_id: UserId = DEFAULT_USER


class ApproveRequest(_Strict):
    decision: Annotated[str, StringConstraints(pattern=r"^(approve|reject)$")] = "approve"
    approver: UserId = "human-reviewer"


# ---------------------------------------------------------------- responses
class StatsResponse(BaseModel):
    text_scans: int
    agent_tasks: int
    blocked: int
    executed: int
    pending_approvals: int
    approved: int
    rejected: int
    expired: int


class HealthResponse(BaseModel):
    status: str
    database: str
    service: str
    version: str


class MatchedPattern(BaseModel):
    category: str
    pattern: str


class ScanResponse(BaseModel):
    risk_level: str            # LOW | MEDIUM | HIGH   (from the detector)
    risk_score: int            # 0..100 (detector "score")
    matched_patterns: List[MatchedPattern]
    reason: str
    decision: str              # content-level verdict: ALLOW | APPROVAL | BLOCK
    detector_ok: bool          # False => detector crashed, failed closed


class StepResult(BaseModel):
    step: int
    tool: str
    arguments: Dict[str, Any]
    origin: str                # "user_task" | "tool_output"
    decision: str              # ALLOW | BLOCK | APPROVAL
    risk_score: int
    reason: str
    executed: bool
    output: Optional[Any] = None
    output_risk_score: Optional[int] = None
    error: Optional[str] = None
    approval_id: Optional[str] = None


class TaskResponse(BaseModel):
    task_id: str
    user_id: str
    status: str                # completed | blocked | pending_approval
    task_risk_score: int
    summary: str
    steps: List[StepResult]


class ApprovalView(BaseModel):
    id: str
    status: str                # pending | approved | rejected | expired | used
    tool: str
    arguments: Dict[str, Any]
    user_id: str
    action_hash: str
    risk_score: int
    reason: str
    created_at: float
    expires_at: float
    decided_by: Optional[str] = None
    decided_at: Optional[float] = None
    used_at: Optional[float] = None


class ApproveResponse(BaseModel):
    approval_id: str
    status: str                # used (approved + executed) | rejected
    executed: bool
    output: Optional[Any] = None
    error: Optional[str] = None


class LogEntry(BaseModel):
    id: int
    timestamp: float
    event: str
    user_id: Optional[str] = None
    tool: Optional[str] = None
    decision: Optional[str] = None
    risk_score: Optional[int] = None
    reason: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class ErrorResponse(BaseModel):
    detail: str
