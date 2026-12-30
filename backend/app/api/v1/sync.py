"""Account email synchronization endpoints."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.v1.batch_analysis import progress, schedule_missing
from app.core.auth import SessionData, require_csrf
from app.core.config import Settings, get_settings
from app.core.redis_client import get_redis_client
from app.db.session import get_session_factory
from app.db.workspace import get_db
from app.services.ingestion import enqueue_sync_job
from app.worker.jobs import WorkerRunner
from app.worker.queue import RedisJobQueue

router = APIRouter(tags=["sync"])


class SyncRequest(BaseModel):
    """Optional request body for triggering an account sync."""

    force_full: bool = False
    execute_now: bool = False


class SyncResponse(BaseModel):
    """Outcome of enqueueing (and optionally immediately running) a sync job."""

    job_id: str
    status: str
    summary: dict[str, Any] | None = None


@router.post("/accounts/{account_id}/sync", response_model=SyncResponse)
def trigger_account_sync(
    account_id: str,
    tasks: BackgroundTasks,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    payload: SyncRequest | None = None,
    force_full: bool | None = None,
    execute_now: bool | None = None,
) -> SyncResponse:
    """Enqueue an incremental (or full) sync job for an OAuth account."""
    resolved_force_full = (
        force_full
        if force_full is not None
        else (payload.force_full if payload is not None else False)
    )
    resolved_execute_now = (
        execute_now
        if execute_now is not None
        else (payload.execute_now if payload is not None else False)
    )

    queue = RedisJobQueue(get_redis_client(settings))
    job = enqueue_sync_job(
        db,
        queue,
        account_id=account_id,
        actor_id=user.username,
        force_full=resolved_force_full,
        enqueue=not resolved_execute_now,
    )

    summary: dict[str, Any] | None = None
    if resolved_execute_now:
        runner = WorkerRunner(
            session_factory=get_session_factory(settings.database_url),
            queue=queue,
            settings=settings,
        )
        runner.process_job(job.id)
        db.refresh(job)
        if runner.last_job_id == job.id:
            summary = runner.last_summary
        if (
            settings.google_read_only
            and settings.use_fake_redis
            and settings.analysis_enabled
            and (not settings.google_sign_in or progress(db, account_id, settings).enabled)
            and job.status in {"succeeded", "partial_failure"}
        ):
            schedule_missing(db, account_id, settings, tasks, user.username)

    return SyncResponse(job_id=job.id, status=job.status, summary=summary)
