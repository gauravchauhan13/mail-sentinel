"""Background worker runner with atomic job claiming, retries, DLQ, and replay."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from time import monotonic
from typing import Any, cast

from sqlalchemy import and_, or_, select, text, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.core.errors import AppError, ConflictError, NotFoundError, ProviderError, ValidationError
from app.core.logging import get_logger, redact_secrets
from app.core.redis_client import get_redis_client
from app.db.models import ApprovalItem, EmailClassification, Job
from app.providers.protocols import CalendarProvider, LLMProvider, MailProvider
from app.services.analyzer import analyze_email_record
from app.services.audit import record_audit_event
from app.services.executor import execute_approval_item
from app.services.ingestion import ingest_account_emails, ingest_single_message
from app.worker.queue import RedisJobQueue
from app.worker.retry import next_retry_at

logger = get_logger(__name__)

JobHandler = Callable[[Session, Job], dict[str, Any]]


def _is_valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return True


def _redact_error(exc: Exception) -> str:
    redacted = redact_secrets(str(exc))
    return redacted if isinstance(redacted, str) else str(redacted)


class WorkerRunner:
    """Executes queued background jobs with exponential backoff and dead-letter handling."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        queue: RedisJobQueue,
        settings: Settings,
        *,
        mail_provider: MailProvider | None = None,
        calendar_provider: CalendarProvider | None = None,
        llm_provider: LLMProvider | None = None,
        retry_base_seconds: float = 0.5,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        """Initialize the worker runner and register default ingestion and analysis handlers."""
        self._session_factory = session_factory
        self._queue = queue
        self._settings = settings
        self._mail_provider = mail_provider
        self._calendar_provider = calendar_provider
        self._llm_provider = llm_provider
        self._retry_base_seconds = retry_base_seconds
        self.clock = clock
        self._stop_requested = False
        self._recover_at = 0.0
        self._handlers: dict[str, JobHandler] = {}
        self.last_job_id: str | None = None
        self.last_summary: dict[str, Any] | None = None

        self.register_handler("sync_account", self._handle_sync_account)
        self.register_handler("ingest_message", self._handle_ingest_message)
        self.register_handler("analyze_email", self._handle_analyze_email)
        self.register_handler("execute_approval", self._handle_execute_approval)

    def register_handler(self, job_type: str, handler: JobHandler) -> None:
        """Register or replace the handler callable for a job type."""
        self._handlers[job_type] = handler

    def _handle_sync_account(self, db: Session, job: Job) -> dict[str, Any]:
        account_id = job.payload_json.get("account_id") or job.account_id
        if not isinstance(account_id, str) or not account_id:
            raise ValidationError(
                "sync_account job missing account_id",
                code="invalid_job_payload",
            )
        force_full = bool(job.payload_json.get("force_full", False))
        return ingest_account_emails(
            db,
            self._queue,
            account_id=account_id,
            settings=self._settings,
            mail_provider=self._mail_provider,
            actor_id="worker",
            force_full=force_full,
        )

    def _handle_ingest_message(self, db: Session, job: Job) -> dict[str, Any]:
        account_id = job.payload_json.get("account_id") or job.account_id
        provider_message_id = job.payload_json.get("provider_message_id")
        if not isinstance(account_id, str) or not account_id:
            raise ValidationError(
                "ingest_message job missing account_id",
                code="invalid_job_payload",
            )
        if not isinstance(provider_message_id, str) or not provider_message_id:
            raise ValidationError(
                "ingest_message job missing provider_message_id",
                code="invalid_job_payload",
            )
        return ingest_single_message(
            db,
            self._queue,
            account_id=account_id,
            provider_message_id=provider_message_id,
            settings=self._settings,
            mail_provider=self._mail_provider,
            actor_id="worker",
            exclude_job_id=job.id,
        )

    def _handle_analyze_email(self, db: Session, job: Job) -> dict[str, Any]:
        email_id = job.payload_json.get("email_id")
        if not isinstance(email_id, str) or not email_id:
            raise ValidationError(
                "analyze_email job missing email_id",
                code="invalid_job_payload",
            )
        if db.scalar(
            select(EmailClassification.id).where(EmailClassification.email_id == email_id)
        ):
            return {"email_id": email_id, "already_analyzed": True}
        return analyze_email_record(
            db,
            email_id=email_id,
            settings=self._settings,
            llm_provider=self._llm_provider,
            actor_id="worker",
        )

    def _handle_execute_approval(self, db: Session, job: Job) -> dict[str, Any]:
        approval_id = job.payload_json.get("approval_id")
        if not isinstance(approval_id, str) or not approval_id:
            raise ValidationError(
                "execute_approval job missing approval_id",
                code="invalid_job_payload",
            )
        return execute_approval_item(
            db,
            approval_id=approval_id,
            settings=self._settings,
            mail_provider=self._mail_provider,
            calendar_provider=self._calendar_provider,
            actor_id="worker",
        )

    def _transition_failure(
        self,
        db: Session,
        *,
        job_id: str,
        exc: Exception,
        allow_retry: bool,
    ) -> str:
        db.rollback()
        job = db.get(Job, job_id)
        if job is None:
            return "missing"

        now = datetime.now(UTC)
        error_text = _redact_error(exc)
        job.locked_at = None
        job.last_error = (
            "delivery_uncertain"
            if isinstance(exc, ProviderError) and exc.code == "delivery_uncertain"
            else error_text
        )
        job.updated_at = now

        if allow_retry and job.attempts < job.max_attempts:
            run_at = next_retry_at(
                job.attempts,
                now=now,
                base_seconds=self._retry_base_seconds,
            )
            job.status = "retrying"
            job.next_run_at = run_at
            record_audit_event(
                db,
                actor_type="worker",
                actor_id="worker",
                action="job_retrying",
                resource_type="job",
                resource_id=job.id,
                metadata={
                    "job_type": job.job_type,
                    "attempt": job.attempts,
                    "max_attempts": job.max_attempts,
                    "next_run_at": run_at.isoformat(),
                    "error": error_text,
                },
            )
            db.commit()
            self._queue.enqueue_delayed(job.id, run_at)
            return "retrying"

        job.status = "dead_letter"
        job.next_run_at = None
        record_audit_event(
            db,
            actor_type="worker",
            actor_id="worker",
            action="job_dead_lettered",
            resource_type="job",
            resource_id=job.id,
            metadata={
                "job_type": job.job_type,
                "attempt": job.attempts,
                "max_attempts": job.max_attempts,
                "error": error_text,
            },
        )
        db.commit()
        return "dead_letter"

    def process_job(self, job_id: str) -> str:
        """Atomically claim and execute a job, handling retry backoff and dead-lettering."""
        self.last_job_id = job_id
        self.last_summary = None
        if not _is_valid_uuid(job_id):
            return "missing"

        with self._session_factory() as guard:
            if guard.get_bind().dialect.name == "postgresql":
                # Hold a separate transaction across handler commits. PostgreSQL
                # releases this lock when a crashed worker disconnects.
                locked = guard.scalar(
                    text("SELECT pg_try_advisory_xact_lock(hashtextextended(:job, 0))"),
                    {"job": job_id},
                )
                if not locked:
                    return "running"
                return self._run_claimed(job_id, recover_running=True)
            return self._run_claimed(job_id, recover_running=False)

    def _run_claimed(self, job_id: str, *, recover_running: bool) -> str:
        with self._session_factory() as db:
            now = self.clock()
            if recover_running:
                prior = db.get(Job, job_id)
                if prior and prior.status == "running":
                    self._recover_interrupted(db, prior)
                    db.commit()
                    if prior.status != "queued":
                        return prior.status
                    db.expire_all()
            claim_stmt = (
                update(Job)
                .where(
                    Job.id == job_id,
                    Job.status.in_(("queued", "retrying")),
                    or_(Job.next_run_at.is_(None), Job.next_run_at <= now),
                )
                .values(
                    status="running",
                    locked_at=now,
                    attempts=Job.attempts + 1,
                    updated_at=now,
                )
            )
            claim_result = cast(CursorResult[Any], db.execute(claim_stmt))
            if claim_result.rowcount != 1:
                db.rollback()
                existing = db.get(Job, job_id)
                return existing.status if existing is not None else "missing"
            db.commit()

            job = db.get(Job, job_id)
            if job is None:
                return "missing"

            handler = self._handlers.get(job.job_type)
            if handler is None:
                return self._transition_failure(
                    db,
                    job_id=job_id,
                    exc=AppError(
                        f"No handler registered for job type '{job.job_type}'",
                        code="unknown_job_type",
                        status_code=400,
                    ),
                    allow_retry=False,
                )

            try:
                summary = handler(db, job)
            except (ProviderError, TimeoutError, ConnectionError) as exc:
                is_transient = isinstance(exc, (TimeoutError, ConnectionError)) or (
                    isinstance(exc, ProviderError) and exc.transient
                )
                logger.warning(
                    "Job %s (%s) raised %s (transient=%s)",
                    job_id,
                    job.job_type,
                    type(exc).__name__,
                    is_transient,
                )
                return self._transition_failure(
                    db,
                    job_id=job_id,
                    exc=exc,
                    allow_retry=is_transient,
                )
            except (AppError, Exception) as exc:
                logger.exception("Job %s (%s) failed unexpectedly", job_id, job.job_type)
                return self._transition_failure(
                    db,
                    job_id=job_id,
                    exc=exc,
                    allow_retry=False,
                )

            completed_job = db.get(Job, job_id)
            if completed_job is None:
                return "missing"

            safe_summary = summary if isinstance(summary, dict) else {}
            failed_ids = safe_summary.get("failed_message_ids")
            final_status = "partial_failure" if failed_ids else "succeeded"

            completed_job.status = final_status
            completed_job.last_error = None
            completed_job.next_run_at = None
            completed_job.locked_at = None
            completed_job.updated_at = datetime.now(UTC)

            record_audit_event(
                db,
                actor_type="worker",
                actor_id="worker",
                action=(
                    "job_partial_failure" if final_status == "partial_failure" else "job_succeeded"
                ),
                resource_type="job",
                resource_id=completed_job.id,
                metadata={
                    "job_type": completed_job.job_type,
                    "attempt": completed_job.attempts,
                    "status": final_status,
                    "summary": {
                        key: value
                        for key, value in safe_summary.items()
                        if key not in {"proposed_reply_subject", "proposed_reply_body"}
                    },
                },
            )
            db.commit()
            self.last_summary = safe_summary
            return final_status

    def _recover_interrupted(self, db: Session, job: Job) -> None:
        # Called only while owning the job's PostgreSQL advisory lock.
        job.locked_at = None
        job.status = "queued" if job.attempts < job.max_attempts else "dead_letter"
        job.last_error = "worker_interrupted"
        if job.job_type == "execute_approval":
            approval_id = job.payload_json.get("approval_id")
            item = (
                db.get(ApprovalItem, approval_id, with_for_update=True)
                if isinstance(approval_id, str) and _is_valid_uuid(approval_id)
                else None
            )
            if item and item.status == "executed":
                job.status = "succeeded"
                job.last_error = None
            elif item and item.claim_token:
                item.status = "failed"
                item.delivery_uncertain = True
                item.last_error = "worker_interrupted_check_provider"
                item.claim_token = None
                job.status = "dead_letter"
                job.last_error = "delivery_uncertain"
            elif not item or item.status != "approved" or item.delivery_uncertain:
                job.status = "dead_letter"
        record_audit_event(
            db,
            actor_type="worker",
            actor_id="worker",
            action="job_interrupted",
            resource_type="job",
            resource_id=job.id,
            metadata={"status": job.status, "reason": job.last_error},
        )

    def recover_jobs(self) -> None:
        """Find durable work missed by Redis and check abandoned PostgreSQL jobs."""
        now = datetime.now(UTC)
        cutoff = now - timedelta(minutes=2)
        with self._session_factory() as db:
            eligible = and_(
                Job.status.in_(("queued", "retrying")),
                Job.updated_at < cutoff,
                or_(Job.next_run_at.is_(None), Job.next_run_at <= now),
            )
            if db.get_bind().dialect.name == "postgresql":
                eligible = or_(eligible, and_(Job.status == "running", Job.locked_at < cutoff))
            ids = list(
                db.scalars(select(Job.id).where(eligible).order_by(Job.updated_at).limit(20))
            )
        for job_id in ids:
            if self._stop_requested:
                break
            self.process_job(job_id)

    def run_once(self, *, timeout_seconds: int = 0) -> bool:
        """Pop and process at most one ready job; return True if a job was processed."""
        job_id = self._queue.pop_next(timeout_seconds=timeout_seconds)
        if job_id is None:
            return False
        self.process_job(job_id)
        return True

    def request_stop(self) -> None:
        """Signal the worker loop to exit cleanly after the current poll iteration."""
        self._stop_requested = True

    def run_forever(self, *, poll_timeout: int = 1) -> None:
        """Continuously poll and execute jobs until request_stop() is called."""
        logger.info("Worker loop started (poll_timeout=%ss)", poll_timeout)
        heartbeat_at = 0.0
        while not self._stop_requested:
            if monotonic() >= heartbeat_at:
                get_redis_client(self._settings).set(
                    "mail_assistant:worker:last_poll", datetime.now(UTC).isoformat(), ex=300
                )
                heartbeat_at = monotonic() + 15
            if monotonic() >= self._recover_at:
                self.recover_jobs()
                self._recover_at = monotonic() + 30
            self.run_once(timeout_seconds=poll_timeout)
        logger.info("Worker loop stopped cleanly")


def replay_dead_letter_job(
    db: Session,
    queue: RedisJobQueue,
    *,
    job_id: str,
    actor_id: str,
) -> Job:
    """Reset a dead-letter job back to queued with zero attempts and enqueue it."""
    if not _is_valid_uuid(job_id):
        raise NotFoundError("Job not found", code="job_not_found")
    job = db.get(Job, job_id)
    if job is None:
        raise NotFoundError("Job not found", code="job_not_found")
    if job.status != "dead_letter":
        raise ConflictError(
            "Only dead-letter jobs can be replayed",
            code="job_not_dead_letter",
            details={"status": job.status},
        )

    if job.last_error == "delivery_uncertain":
        raise ConflictError(
            "Reconcile delivery with provider before taking further action",
            code="delivery_uncertain",
        )
    now = datetime.now(UTC)
    job.status = "queued"
    job.attempts = 0
    job.next_run_at = None
    job.last_error = None
    job.locked_at = None
    job.updated_at = now

    record_audit_event(
        db,
        actor_type="user",
        actor_id=actor_id,
        action="job_replayed",
        resource_type="job",
        resource_id=job.id,
        metadata={
            "job_type": job.job_type,
            "account_id": job.account_id,
        },
    )
    db.commit()
    db.refresh(job)
    queue.enqueue(job.id)
    return job
