"""Task listing, manual creation, and update endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.core.auth import SessionData, get_current_user, require_csrf
from app.db.workspace import get_db
from app.services.tasks import create_manual_task, list_tasks, update_task

router = APIRouter(prefix="/tasks", tags=["tasks"])


class TaskSummary(BaseModel):
    """Serialized representation of a persisted Task."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    account_id: str
    source_email_id: str
    title: str
    description: str
    owner: str | None = None
    due_at: datetime | None = None
    status: str
    priority: str
    dedup_hash: str
    created_at: datetime
    updated_at: datetime


class CreateTaskRequest(BaseModel):
    """Request payload for creating a manual task linked to an email."""

    account_id: str
    source_email_id: str
    title: str = Field(min_length=1, max_length=500)
    description: str = Field(default="", max_length=2000)
    owner: str | None = Field(default=None, max_length=320)
    due_at: datetime | None = None
    priority: Literal["low", "medium", "high", "urgent"] = "medium"


class UpdateTaskRequest(BaseModel):
    """Request payload for updating mutable fields on an existing task."""

    status: Literal["open", "in_progress", "done", "cancelled", "dismissed"] | None = None
    priority: Literal["low", "medium", "high", "urgent"] | None = None
    owner: str | None = Field(default=None, max_length=320)
    due_at: datetime | None = None


@router.get("", response_model=list[TaskSummary])
def get_tasks(
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    task_status: Annotated[str | None, Query(alias="status")] = None,
    priority: str | None = None,
    source_email_id: str | None = None,
    account_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[TaskSummary]:
    """List tasks filtered by optional status, priority, source email, and account."""
    del user
    tasks = list_tasks(
        db,
        status=task_status,
        priority=priority,
        source_email_id=source_email_id,
        account_id=account_id,
        limit=limit,
        offset=offset,
    )
    return [TaskSummary.model_validate(task) for task in tasks]


@router.post("", response_model=TaskSummary, status_code=status.HTTP_201_CREATED)
def post_task(
    payload: CreateTaskRequest,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
) -> TaskSummary:
    """Create a manual task linked to an ingested email."""
    task = create_manual_task(
        db,
        account_id=payload.account_id,
        source_email_id=payload.source_email_id,
        title=payload.title,
        description=payload.description,
        owner=payload.owner,
        due_at=payload.due_at,
        priority=payload.priority,
        actor_id=user.username,
    )
    return TaskSummary.model_validate(task)


@router.patch("/{task_id}", response_model=TaskSummary)
def patch_task(
    task_id: str,
    payload: UpdateTaskRequest,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
) -> TaskSummary:
    """Update status, priority, owner, or due date on an existing task."""
    task = update_task(
        db,
        task_id=task_id,
        actor_id=user.username,
        status=payload.status,
        priority=payload.priority,
        owner=payload.owner,
        due_at=payload.due_at,
    )
    return TaskSummary.model_validate(task)
