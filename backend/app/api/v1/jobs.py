"""Background job inspection and dead-letter queue replay endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.v1.batch_analysis import run_local
from app.core.auth import SessionData, get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.errors import NotFoundError
from app.core.redis_client import get_redis_client
from app.db.models import ApprovalItem, Job, OAuthAccount
from app.db.workspace import get_db
from app.worker.jobs import replay_dead_letter_job
from app.worker.queue import RedisJobQueue

router = APIRouter(prefix="/jobs", tags=["jobs"])


class JobSummary(BaseModel):
    """Serialized representation of a background worker Job."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    job_type: str
    account_id: str | None = None
    payload_json: dict[str, Any]
    idempotency_key: str
    status: str
    attempts: int
    max_attempts: int
    next_run_at: datetime | None = None
    last_error: str | None = None
    locked_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


@router.get("", response_model=list[JobSummary])
def list_jobs(
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    status: str | None = None,
    job_type: str | None = None,
    account_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[JobSummary]:
    """List background jobs with optional status, job_type, and account_id filters."""
    del user
    stmt = select(Job)
    if status is not None:
        stmt = stmt.where(Job.status == status)
    if job_type is not None:
        stmt = stmt.where(Job.job_type == job_type)
    if account_id is not None:
        try:
            uuid.UUID(account_id)
        except ValueError:
            return []
        stmt = stmt.where(Job.account_id == account_id)
    stmt = stmt.order_by(Job.created_at.desc()).limit(limit).offset(offset)
    jobs = db.execute(stmt).scalars().all()
    return [JobSummary.model_validate(job) for job in jobs]


@router.get("/operations")
def operations(
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Return aggregate worker signals without mailbox content or job payloads."""
    redis = get_redis_client(settings)
    return {
        "worker_last_poll": redis.get("mail_assistant:worker:last_poll"),
        "queue": {} if user.account_id else RedisJobQueue(redis).queue_depth(),
        "jobs": dict(db.execute(select(Job.status, func.count()).group_by(Job.status)).all()),
        "oldest_pending": db.scalar(
            select(func.min(Job.created_at)).where(
                Job.status.in_(("queued", "running", "retrying"))
            )
        ),
        "uncertain_deliveries": db.scalar(
            select(func.count())
            .select_from(ApprovalItem)
            .where(ApprovalItem.delivery_uncertain.is_(True))
        ),
        "reconnect_required": db.scalar(
            select(func.count())
            .select_from(OAuthAccount)
            .where(OAuthAccount.sync_status == "reconnect_required")
        ),
        "mail_writes": settings.writes_allowed("send_email"),
        "calendar_writes": settings.writes_allowed("create_calendar_event"),
        "mock_mode": settings.mock_mode,
        "analysis_enabled": settings.analysis_enabled,
    }


@router.get("/{job_id}", response_model=JobSummary)
def get_job(
    job_id: str,
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> JobSummary:
    """Return details for a single background job."""
    del user
    try:
        uuid.UUID(job_id)
    except ValueError as exc:
        raise NotFoundError("Job not found", code="job_not_found") from exc
    job = db.get(Job, job_id)
    if job is None:
        raise NotFoundError("Job not found", code="job_not_found")
    return JobSummary.model_validate(job)


@router.post("/{job_id}/replay", response_model=JobSummary)
def replay_job(
    tasks: BackgroundTasks,
    job_id: str,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> JobSummary:
    """Replay a dead-letter job back onto the ready queue."""
    queue = RedisJobQueue(get_redis_client(settings))
    job = replay_dead_letter_job(db, queue, job_id=job_id, actor_id=user.username)
    if settings.use_fake_redis and settings.analysis_enabled and job.job_type == "analyze_email":
        tasks.add_task(run_local, settings, [job.id])
    return JobSummary.model_validate(job)
