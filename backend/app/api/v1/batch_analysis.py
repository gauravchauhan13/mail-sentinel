"""Account-wide analysis using the same idempotent jobs as normal ingestion."""

from datetime import UTC, datetime, timedelta
from time import sleep
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends
from pydantic import BaseModel
from sqlalchemy import String, cast, func, select
from sqlalchemy.orm import Session

from app.core.auth import SessionData, get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.errors import NotFoundError, ValidationError
from app.core.redis_client import get_redis_client
from app.db.models import Email, EmailClassification, Job, OAuthAccount
from app.db.session import get_session_factory
from app.db.workspace import get_db
from app.services.ingestion import create_or_get_job
from app.worker.jobs import WorkerRunner, replay_dead_letter_job
from app.worker.queue import RedisJobQueue

router = APIRouter(prefix="/accounts", tags=["analysis"])


class Progress(BaseModel):
    total: int
    analyzed: int
    pending: int
    failed: int
    enabled: bool
    local: bool
    provider: str
    inline: bool
    stalled: bool = False
    provider_status: int | None = None


def progress(db: Session, account_id: str, settings: Settings) -> Progress:
    account = db.get(OAuthAccount, account_id)
    if account is None:
        raise NotFoundError("Account not found", code="account_not_found")
    missing = EmailClassification.id.is_(None)
    row = db.execute(
        select(
            func.count(Email.id),
            func.count(EmailClassification.id),
            func.count(Job.id).filter(missing, Job.status.in_(("queued", "retrying", "running"))),
            func.count(Job.id).filter(missing, Job.status == "dead_letter"),
            func.count(Job.id).filter(missing, Job.status.in_(("running", "retrying"))),
            func.max(Job.updated_at).filter(missing),
            func.max(Job.last_error).filter(
                missing, Job.status == "dead_letter", Job.last_error.like("Gemini HTTP %")
            ),
        )
        .select_from(Email)
        .outerjoin(EmailClassification, EmailClassification.email_id == Email.id)
        .outerjoin(Job, Job.idempotency_key == "analyze:" + cast(Email.id, String))
        .where(Email.account_id == account_id)
    ).one()
    stalled = bool(
        settings.use_fake_redis
        and row[2]
        and not row[4]
        and row[5]
        and row[5].replace(tzinfo=UTC) < datetime.now(UTC) - timedelta(seconds=25)
    )
    code = (row[6] or "")[12:15]
    return Progress(
        stalled=stalled,
        provider_status=int(code) if code.isdecimal() else None,
        total=row[0],
        analyzed=row[1],
        pending=row[2],
        failed=row[3],
        enabled=settings.analysis_enabled
        and (not settings.google_sign_in or bool(account.gemini_key_enc)),
        inline=settings.use_fake_redis,
        provider="Local rules"
        if settings.mock_mode or settings.llm_provider == "mock"
        else ("Gemini 3.1 Flash-Lite" if settings.llm_provider == "gemini" else "External AI"),
        local=settings.mock_mode or settings.llm_provider == "mock",
    )


@router.get("/{account_id}/analysis")
def get_progress(
    account_id: UUID,
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> Progress:
    return progress(db, str(account_id), settings)


def run_local(settings: Settings, job_ids: list[str]) -> None:
    queue = RedisJobQueue(get_redis_client(settings))
    runner = WorkerRunner(get_session_factory(settings.database_url), queue, settings)
    for job_id in job_ids:
        status = runner.process_job(job_id)
        while status == "retrying":
            with get_session_factory(settings.database_url)() as db:
                due = db.scalar(select(Job.next_run_at).where(Job.id == job_id))
            if due is None:
                break
            sleep(max(0, (due - datetime.now(UTC)).total_seconds()) + 0.05)
            status = runner.process_job(job_id)
        if status in {"succeeded", "dead_letter", "missing"}:
            queue.discard_ready(job_id)
        if status == "dead_letter" and settings.llm_provider == "gemini":
            with get_session_factory(settings.database_url)() as db:
                error = db.scalar(select(Job.last_error).where(Job.id == job_id))
            if error and error.startswith(
                (
                    "Gemini HTTP 400.",
                    "Gemini HTTP 401.",
                    "Gemini HTTP 403.",
                    "Gemini HTTP 404.",
                    "Gemini HTTP 429.",
                )
            ):
                break


def schedule_missing(
    db: Session,
    account_id: str,
    settings: Settings,
    tasks: BackgroundTasks,
    actor: str,
    retry_failed: bool = False,
) -> None:
    queue = RedisJobQueue(get_redis_client(settings))
    ids = list(
        db.scalars(
            select(Email.id)
            .outerjoin(EmailClassification, EmailClassification.email_id == Email.id)
            .where(Email.account_id == account_id, EmailClassification.id.is_(None))
            .order_by(Email.received_at.desc())
        )
    )
    local_ids = []
    new_ids = []
    for email_id in ids:
        job, created = create_or_get_job(
            db,
            job_type="analyze_email",
            account_id=account_id,
            payload={"email_id": email_id, "account_id": account_id},
            idempotency_key=f"analyze:{email_id}",
        )
        if (
            job.job_type != "analyze_email"
            or job.account_id != account_id
            or job.payload_json.get("email_id") != email_id
        ):
            continue
        if retry_failed and job.status == "dead_letter":
            job = replay_dead_letter_job(db, queue, job_id=job.id, actor_id=actor)
        if settings.use_fake_redis:
            if job.status in {"queued", "retrying"}:
                if retry_failed and job.status == "queued":
                    job.updated_at = datetime.now(UTC)
                local_ids.append(job.id)
        elif created:
            new_ids.append(job.id)
    db.commit()
    for job_id in new_ids:
        queue.enqueue(job_id)
    if local_ids:
        tasks.add_task(run_local, settings, local_ids)


@router.post("/{account_id}/analyze-all", status_code=202)
def analyze_all(
    account_id: UUID,
    tasks: BackgroundTasks,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    retry_failed: bool = False,
    allow_external: bool = False,
) -> Progress:
    aid = str(account_id)
    state = progress(db, aid, settings)
    if not state.enabled:
        raise ValidationError("Analysis is disabled", code="analysis_disabled")
    if not state.local and not allow_external:
        raise ValidationError(
            "Confirm external processing first", code="external_confirmation_required"
        )
    if state.analyzed != state.total:
        schedule_missing(db, aid, settings, tasks, user.username, retry_failed)
    return progress(db, aid, settings)
