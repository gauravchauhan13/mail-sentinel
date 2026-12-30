"""Incremental email ingestion, idempotent job creation, and single-message retry helpers."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import NotFoundError, ProviderError
from app.core.logging import get_logger, redact_secrets
from app.db.models import Email, EmailClassification, Job, OAuthAccount
from app.providers.factory import get_mail_provider
from app.providers.protocols import MailProvider, ProviderMessage
from app.security.sanitizer import sanitize_email_content, sanitize_header_value
from app.services.audit import record_audit_event
from app.services.tokens import access_token_for
from app.worker.queue import RedisJobQueue

logger = get_logger(__name__)

ACTIVE_JOB_STATUSES = ("queued", "running", "retrying")
_HORIZONTAL_WS_RE = re.compile(r"[ \t\f\v]+")
_EXCESS_NEWLINES_RE = re.compile(r"\n{3,}")
_MAX_IDEMPOTENCY_KEY_LEN = 128


def basic_sanitize_text(text: str, max_len: int = 16000) -> str:
    """Strip NUL bytes, normalize whitespace/newlines, and truncate to max_len."""
    if max_len <= 0 or not text:
        return ""
    cleaned = text.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
    normalized_lines = [_HORIZONTAL_WS_RE.sub(" ", line).strip() for line in cleaned.split("\n")]
    normalized = _EXCESS_NEWLINES_RE.sub("\n\n", "\n".join(normalized_lines)).strip()
    return normalized[:max_len]


def _is_valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return True


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _bounded_idempotency_key(raw_key: str, max_len: int = _MAX_IDEMPOTENCY_KEY_LEN) -> str:
    if len(raw_key) <= max_len:
        return raw_key
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]
    return f"{raw_key[: max_len - 17]}:{digest}"


def _redact_error_message(exc: Exception) -> str:
    redacted = redact_secrets(str(exc))
    return redacted if isinstance(redacted, str) else str(redacted)


def create_or_get_job(
    db: Session,
    *,
    job_type: str,
    account_id: str | None,
    payload: dict[str, Any],
    idempotency_key: str,
    max_attempts: int = 3,
) -> tuple[Job, bool]:
    """Idempotently create or fetch a Job by idempotency_key, returning (job, created)."""
    bounded_key = _bounded_idempotency_key(idempotency_key)
    existing = db.execute(
        select(Job).where(Job.idempotency_key == bounded_key)
    ).scalar_one_or_none()
    if existing is not None:
        return existing, False

    job = Job(
        job_type=job_type,
        account_id=account_id,
        payload_json=dict(payload),
        idempotency_key=bounded_key,
        status="queued",
        attempts=0,
        max_attempts=max_attempts,
    )
    try:
        with db.begin_nested():
            db.add(job)
            db.flush()
    except IntegrityError:
        existing = db.execute(
            select(Job).where(Job.idempotency_key == bounded_key)
        ).scalar_one_or_none()
        if existing is None:
            raise
        return existing, False

    return job, True


def enqueue_sync_job(
    db: Session,
    queue: RedisJobQueue,
    *,
    account_id: str,
    actor_id: str,
    force_full: bool = False,
    idempotency_key: str | None = None,
    enqueue: bool = True,
) -> Job:
    """Validate account, reuse active sync job if unkeyed, persist Job, audit, and enqueue."""
    if not _is_valid_uuid(account_id):
        raise NotFoundError("OAuth account not found", code="account_not_found")
    account = db.get(OAuthAccount, account_id)
    if account is None:
        raise NotFoundError("OAuth account not found", code="account_not_found")

    if idempotency_key is None:
        active_job = (
            db.execute(
                select(Job)
                .where(
                    Job.job_type == "sync_account",
                    Job.account_id == account_id,
                    Job.status.in_(ACTIVE_JOB_STATUSES),
                )
                .order_by(Job.created_at.desc())
            )
            .scalars()
            .first()
        )
        if active_job is not None:
            return active_job
        resolved_key = f"sync:{account_id}:{uuid.uuid4().hex[:12]}"
    else:
        resolved_key = idempotency_key

    job, created = create_or_get_job(
        db,
        job_type="sync_account",
        account_id=account_id,
        payload={"account_id": account_id, "force_full": force_full},
        idempotency_key=resolved_key,
    )
    if created:
        record_audit_event(
            db,
            actor_type="user",
            actor_id=actor_id,
            action="sync_job_enqueued",
            resource_type="job",
            resource_id=job.id,
            metadata={
                "account_id": account_id,
                "job_type": job.job_type,
                "force_full": force_full,
                "idempotency_key": job.idempotency_key,
            },
        )
        db.commit()
        db.refresh(job)
        if enqueue:
            queue.enqueue(job.id)
    return job


def _persist_provider_message(
    db: Session,
    *,
    account_id: str,
    message: ProviderMessage,
) -> tuple[Email, bool]:
    existing = db.execute(
        select(Email).where(
            Email.account_id == account_id,
            Email.provider_message_id == message.provider_message_id,
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing, False

    sanitization_report = sanitize_email_content(message.body_raw)
    body_sanitized = sanitization_report.sanitized_text
    snippet = (
        sanitize_email_content(message.snippet, max_length=1000).sanitized_text
        if message.snippet
        else body_sanitized[:280]
    )
    subject = sanitize_header_value(message.subject, max_length=1000)
    sender = sanitize_header_value(message.sender, max_length=320)
    recipients = [
        sanitize_header_value(recipient, max_length=320) for recipient in message.recipients
    ]
    raw_headers = redact_secrets(dict(message.headers_subset))
    headers_json = raw_headers if isinstance(raw_headers, dict) else {}

    email = Email(
        account_id=account_id,
        provider_message_id=message.provider_message_id,
        thread_id=message.thread_id,
        sender=sender,
        recipients_json={"to": recipients},
        subject=subject,
        body_sanitized=body_sanitized,
        snippet=snippet,
        received_at=_ensure_utc(message.received_at),
        raw_headers_subset_json=headers_json,
    )
    db.add(email)
    db.flush()
    if any(
        (
            sanitization_report.hidden_html_removed,
            sanitization_report.hidden_injection_detected,
            sanitization_report.scripts_or_styles_removed,
            sanitization_report.bidi_or_zero_width_removed,
            sanitization_report.delimiters_neutralized,
            sanitization_report.truncated,
        )
    ):
        record_audit_event(
            db,
            actor_type="worker",
            actor_id="sanitizer",
            action="email_sanitized",
            resource_type="email",
            resource_id=email.id,
            metadata=sanitization_report.model_dump(exclude={"sanitized_text"}),
        )
    return email, True


def _analysis_job_id(db: Session, email: Email, settings: Settings) -> str | None:
    if settings.google_sign_in:
        account = db.get(OAuthAccount, email.account_id)
        if not account or not account.gemini_key_enc:
            return None
    if not settings.analysis_enabled or db.scalar(
        select(EmailClassification.id).where(EmailClassification.email_id == email.id)
    ):
        return None
    job, created = create_or_get_job(
        db,
        job_type="analyze_email",
        account_id=email.account_id,
        payload={"email_id": email.id, "account_id": email.account_id},
        idempotency_key=f"analyze:{email.id}",
    )
    return job.id if created else None


def ingest_account_emails(
    db: Session,
    queue: RedisJobQueue,
    *,
    account_id: str,
    settings: Settings,
    mail_provider: MailProvider | None = None,
    actor_id: str = "worker",
    force_full: bool = False,
) -> dict[str, Any]:
    """Incrementally ingest messages for an account with per-message savepoint isolation."""
    if not _is_valid_uuid(account_id):
        raise NotFoundError("OAuth account not found", code="account_not_found")
    account = db.get(OAuthAccount, account_id)
    if account is None:
        raise NotFoundError("OAuth account not found", code="account_not_found")

    provider = mail_provider if mail_provider is not None else get_mail_provider(settings)
    access_token = access_token_for(db, account, settings)
    cursor = None if force_full else account.history_id

    account.sync_status = "syncing"
    db.flush()

    try:
        try:
            result = provider.list_incremental(access_token=access_token, history_id=cursor)
        except ProviderError as exc:
            if exc.status_code != 404 or cursor is None:
                raise
            logger.warning(
                "Sync cursor expired for account %s; falling back to bounded full resync",
                account.id,
            )
            record_audit_event(
                db,
                actor_type="worker",
                actor_id=actor_id,
                action="sync_cursor_expired_resync",
                resource_type="oauth_account",
                resource_id=account.id,
                metadata={
                    "previous_history_id": cursor,
                    "status_code": exc.status_code,
                },
            )
            account.history_id = None
            db.flush()
            result = provider.list_incremental(access_token=access_token, history_id=None)
    except Exception as exc:
        account.sync_status = "error"
        account.last_error = _redact_error_message(exc)
        db.commit()
        raise

    ingested_count = 0
    skipped_duplicates = 0
    queued_analysis_jobs = 0
    jobs_to_enqueue: list[str] = []
    failed_ids: list[str] = []
    failed_seen: set[str] = set()

    for message in result.messages:
        persisted_is_new = False
        created_analyze_job_id: str | None = None
        try:
            with db.begin_nested():
                email, is_new = _persist_provider_message(
                    db,
                    account_id=account.id,
                    message=message,
                )
                created_analyze_job_id = _analysis_job_id(db, email, settings)
                persisted_is_new = is_new
        except Exception:
            logger.warning(
                "Failed to persist message %s for account %s; queueing retry",
                message.provider_message_id,
                account.id,
                exc_info=True,
            )
            if message.provider_message_id not in failed_seen:
                failed_seen.add(message.provider_message_id)
                failed_ids.append(message.provider_message_id)
            continue

        if persisted_is_new:
            ingested_count += 1
        else:
            skipped_duplicates += 1
        if created_analyze_job_id is not None:
            queued_analysis_jobs += 1
            jobs_to_enqueue.append(created_analyze_job_id)

    for provider_failed_id in result.failed_message_ids:
        if provider_failed_id not in failed_seen:
            failed_seen.add(provider_failed_id)
            failed_ids.append(provider_failed_id)

    cursor_label = result.next_history_id or "none"
    for msg_id in failed_ids:
        retry_key = _bounded_idempotency_key(f"ingest_msg:{account.id}:{msg_id}:{cursor_label}")
        retry_job, retry_created = create_or_get_job(
            db,
            job_type="ingest_message",
            account_id=account.id,
            payload={"account_id": account.id, "provider_message_id": msg_id},
            idempotency_key=retry_key,
        )
        if retry_created:
            jobs_to_enqueue.append(retry_job.id)

    # Advance watermark only after every message is durably persisted or queued for retry.
    account.history_id = result.next_history_id
    account.sync_status = "partial_failure" if failed_ids else "ok"
    account.last_synced_at = datetime.now(UTC)
    account.last_error = (
        f"Partial sync failure for {len(failed_ids)} message(s)" if failed_ids else None
    )

    summary: dict[str, Any] = {
        "account_id": account.id,
        "ingested_count": ingested_count,
        "skipped_duplicates": skipped_duplicates,
        "queued_analysis_jobs": queued_analysis_jobs,
        "failed_message_ids": failed_ids,
        "history_id": account.history_id,
        "sync_status": account.sync_status,
    }
    record_audit_event(
        db,
        actor_type="worker",
        actor_id=actor_id,
        action="account_synced",
        resource_type="oauth_account",
        resource_id=account.id,
        metadata=summary,
    )
    db.commit()

    for job_id in jobs_to_enqueue:
        queue.enqueue(job_id)

    return summary


def ingest_single_message(
    db: Session,
    queue: RedisJobQueue,
    *,
    account_id: str,
    provider_message_id: str,
    settings: Settings,
    mail_provider: MailProvider | None = None,
    actor_id: str = "worker",
    exclude_job_id: str | None = None,
) -> dict[str, Any]:
    """Fetch and idempotently ingest a single message, clearing partial_failure when done."""
    if not _is_valid_uuid(account_id):
        raise NotFoundError("OAuth account not found", code="account_not_found")
    account = db.get(OAuthAccount, account_id)
    if account is None:
        raise NotFoundError("OAuth account not found", code="account_not_found")

    provider = mail_provider if mail_provider is not None else get_mail_provider(settings)
    access_token = access_token_for(db, account, settings)
    message = provider.get_message(
        access_token=access_token,
        provider_message_id=provider_message_id,
    )

    email, is_new = _persist_provider_message(
        db,
        account_id=account.id,
        message=message,
    )
    analysis_id = _analysis_job_id(db, email, settings)

    remaining_stmt = select(func.count(Job.id)).where(
        Job.job_type == "ingest_message",
        Job.account_id == account.id,
        Job.status.in_(ACTIVE_JOB_STATUSES),
    )
    if exclude_job_id is not None:
        remaining_stmt = remaining_stmt.where(Job.id != exclude_job_id)
    remaining_retries = int(db.execute(remaining_stmt).scalar_one())

    if account.sync_status == "partial_failure" and remaining_retries == 0:
        account.sync_status = "ok"
        account.last_error = None
        account.last_synced_at = datetime.now(UTC)

    summary: dict[str, Any] = {
        "account_id": account.id,
        "email_id": email.id,
        "provider_message_id": provider_message_id,
        "ingested": is_new,
        "queued_analysis_job": analysis_id is not None,
        "remaining_ingest_retries": remaining_retries,
        "sync_status": account.sync_status,
    }
    record_audit_event(
        db,
        actor_type="worker",
        actor_id=actor_id,
        action="message_ingested",
        resource_type="email",
        resource_id=email.id,
        metadata=summary,
    )
    db.commit()

    if analysis_id:
        queue.enqueue(analysis_id)

    return summary
