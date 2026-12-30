"""Append-only audit log query endpoint."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import String, cast, or_, select
from sqlalchemy.orm import Session

from app.core.auth import SessionData, get_current_user
from app.db.models import ApprovalItem, AuditLog, Email, Job, Task
from app.db.workspace import get_db

router = APIRouter(prefix="/audit", tags=["audit"])


class AuditLogSummary(BaseModel):
    """Serialized representation of an append-only AuditLog record."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    actor_type: str
    actor_id: str
    action: str
    resource_type: str
    resource_id: str
    correlation_id: str | None = None
    payload_sha256: str | None = None
    metadata_json: dict[str, Any]
    created_at: datetime


@router.get("", response_model=list[AuditLogSummary])
def list_audit_logs(
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    action: str | None = None,
    resource_type: str | None = None,
    actor_type: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AuditLogSummary]:
    """List append-only audit log entries with optional filtering."""
    stmt = select(AuditLog)
    if user.account_id:
        stmt = stmt.where(
            or_(
                AuditLog.resource_id == user.account_id,
                *(
                    AuditLog.resource_id.in_(
                        select(cast(m.id, String)).where(m.account_id == user.account_id)
                    )
                    for m in (Email, Job, Task, ApprovalItem)
                ),
            )
        )
    if action is not None:
        stmt = stmt.where(AuditLog.action == action)
    if resource_type is not None:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
    if actor_type is not None:
        stmt = stmt.where(AuditLog.actor_type == actor_type)
    stmt = stmt.order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)
    rows = db.execute(stmt).scalars().all()
    return [AuditLogSummary.model_validate(row) for row in rows]
