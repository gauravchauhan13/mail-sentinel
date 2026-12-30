"""HITL approval queue listing, creation, decision, and execution endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.auth import SessionData, get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.redis_client import get_redis_client
from app.db.session import get_session_factory
from app.db.workspace import get_db
from app.services.approvals import (
    approve_item,
    create_approval_item,
    enqueue_approval_execution,
    get_approval_item,
    list_approval_items,
    reject_item,
)
from app.worker.jobs import WorkerRunner
from app.worker.queue import RedisJobQueue

router = APIRouter(prefix="/approvals", tags=["approvals"])


class ApprovalSummary(BaseModel):
    """Serialized representation of a persisted ApprovalItem."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    account_id: str
    source_email_id: str | None = None
    action_type: str
    payload_json: dict[str, Any]
    payload_sha256: str
    status: str
    idempotency_key: str
    decided_by: str | None = None
    decided_at: datetime | None = None
    decision_reason: str | None = None
    execution_attempts: int
    last_error: str | None = None
    external_ref_id: str | None = None
    delivery_uncertain: bool
    executed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class CreateApprovalRequest(BaseModel):
    """Request payload for creating a pending HITL approval item."""

    model_config = ConfigDict(extra="forbid")

    account_id: str
    source_email_id: str | None = None
    action_type: str
    payload: dict[str, Any]
    idempotency_key: str | None = Field(default=None, max_length=128)


class DecisionRequest(BaseModel):
    """Optional reason body for approve/reject transitions."""

    reason: str | None = Field(default=None, max_length=1000)


class ExecuteApprovalRequest(BaseModel):
    """Optional request body for executing an approved item."""

    execute_now: bool = False


class ExecuteApprovalResponse(BaseModel):
    """Outcome of enqueueing (and optionally immediately executing) an approved item."""

    approval_id: str
    job_id: str
    status: str
    external_ref_id: str | None = None
    delivery_uncertain: bool = False


@router.get("", response_model=list[ApprovalSummary])
def get_approvals(
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    approval_status: Annotated[str | None, Query(alias="status")] = None,
    action_type: str | None = None,
    account_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ApprovalSummary]:
    """List approval items filtered by optional status, action_type, and account_id."""
    del user
    items = list_approval_items(
        db,
        status=approval_status,
        action_type=action_type,
        account_id=account_id,
        limit=limit,
        offset=offset,
    )
    return [ApprovalSummary.model_validate(item) for item in items]


@router.post("", response_model=ApprovalSummary, status_code=status.HTTP_201_CREATED)
def post_approval(
    payload: CreateApprovalRequest,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
) -> ApprovalSummary:
    """Create a pending approval item for a validated side-effect action."""
    item = create_approval_item(
        db,
        account_id=payload.account_id,
        source_email_id=payload.source_email_id,
        action_type=payload.action_type,
        payload=payload.payload,
        idempotency_key=f"{user.account_id}:{payload.idempotency_key}"
        if user.account_id and payload.idempotency_key
        else payload.idempotency_key,
        actor_type="user",
        actor_id=user.username,
    )
    return ApprovalSummary.model_validate(item)


@router.get("/{approval_id}", response_model=ApprovalSummary)
def get_approval(
    approval_id: str,
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> ApprovalSummary:
    """Return details for a single approval item."""
    del user
    item = get_approval_item(db, approval_id)
    return ApprovalSummary.model_validate(item)


@router.post("/{approval_id}/approve", response_model=ApprovalSummary)
def post_approve_item(
    approval_id: str,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    payload: DecisionRequest | None = None,
) -> ApprovalSummary:
    """Verify payload integrity and approve a pending approval item."""
    item = approve_item(
        db,
        approval_id=approval_id,
        decided_by=user.username,
        reason=payload.reason if payload is not None else None,
    )
    return ApprovalSummary.model_validate(item)


@router.post("/{approval_id}/reject", response_model=ApprovalSummary)
def post_reject_item(
    approval_id: str,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    payload: DecisionRequest | None = None,
) -> ApprovalSummary:
    """Reject a pending approval item so it can never be executed."""
    item = reject_item(
        db,
        approval_id=approval_id,
        decided_by=user.username,
        reason=payload.reason if payload is not None else None,
    )
    return ApprovalSummary.model_validate(item)


@router.post("/{approval_id}/execute", response_model=ExecuteApprovalResponse)
def post_execute_item(
    approval_id: str,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    payload: ExecuteApprovalRequest | None = None,
    execute_now: bool | None = None,
) -> ExecuteApprovalResponse:
    """Enqueue (or immediately execute) an approved action via the worker runner."""
    resolved_execute_now = (
        execute_now
        if execute_now is not None
        else (payload.execute_now if payload is not None else False)
    )
    item = get_approval_item(db, approval_id)
    if not settings.writes_allowed(item.action_type):
        from app.core.errors import SecurityError

        raise SecurityError("Provider writes are paused", code="writes_paused", status_code=403)
    queue = RedisJobQueue(get_redis_client(settings))
    job = enqueue_approval_execution(
        db,
        queue,
        approval_id=approval_id,
        actor_id=user.username,
        enqueue=not resolved_execute_now,
    )

    if resolved_execute_now:
        runner = WorkerRunner(
            session_factory=get_session_factory(settings.database_url),
            queue=queue,
            settings=settings,
        )
        runner.process_job(job.id)
        db.expire_all()

    item = get_approval_item(db, approval_id)
    return ExecuteApprovalResponse(
        approval_id=item.id,
        job_id=job.id,
        status=item.status,
        external_ref_id=item.external_ref_id,
        delivery_uncertain=item.delivery_uncertain,
    )
