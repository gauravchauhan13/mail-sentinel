"""HITL approval queue models, validation, lifecycle transitions, and job enqueueing."""

from __future__ import annotations

import hashlib
import hmac
import uuid
from datetime import UTC, datetime
from typing import Any, cast

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, SecurityError, ValidationError
from app.db.models import ApprovalItem, Email, EmailClassification, Job, OAuthAccount
from app.security.sanitizer import sanitize_header_value
from app.services.audit import compute_payload_sha256, record_audit_event
from app.services.ingestion import create_or_get_job
from app.worker.queue import RedisJobQueue

_MAX_IDEMPOTENCY_KEY_LEN = 128


def _is_valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return True


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _bounded_idempotency_key(raw_key: str, max_len: int = _MAX_IDEMPOTENCY_KEY_LEN) -> str:
    if len(raw_key) <= max_len:
        return raw_key
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]
    return f"{raw_key[: max_len - 17]}:{digest}"


def _sanitize_address(value: str) -> str:
    cleaned = sanitize_header_value(value, max_length=320)
    if not cleaned or "@" not in cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("Invalid email address")
    return cleaned


class SendEmailPayload(BaseModel):
    """Validated payload schema for outbound email execution."""

    model_config = ConfigDict(extra="forbid")

    to: list[str] = Field(min_length=1, max_length=20)
    subject: str = Field(min_length=1, max_length=300)
    body: str = Field(min_length=1, max_length=12000)
    thread_id: str | None = None

    @field_validator("to")
    @classmethod
    def _validate_recipients(cls, value: list[str]) -> list[str]:
        return [_sanitize_address(item) for item in value]

    @field_validator("subject")
    @classmethod
    def _sanitize_subject(cls, value: str) -> str:
        cleaned = sanitize_header_value(value, max_length=300)
        if not cleaned:
            raise ValueError("Subject must not be empty")
        return cleaned

    @field_validator("body")
    @classmethod
    def _normalize_body(cls, value: str) -> str:
        cleaned = value.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
        if not cleaned.strip():
            raise ValueError("Body must not be empty")
        return cleaned

    @field_validator("thread_id")
    @classmethod
    def _sanitize_thread_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = sanitize_header_value(value, max_length=255)
        if not cleaned:
            raise ValueError("thread_id must not be blank when provided")
        return cleaned


class DraftEmailPayload(SendEmailPayload):
    """Validated payload schema for email draft creation."""


class CreateCalendarEventPayload(BaseModel):
    """Validated payload schema for calendar event creation."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=300)
    start: datetime
    end: datetime
    attendees: list[str] = Field(default_factory=list, max_length=50)
    description: str = Field(default="", max_length=4000)
    calendar_id: str = Field(default="primary", max_length=128)

    @field_validator("summary")
    @classmethod
    def _sanitize_summary(cls, value: str) -> str:
        cleaned = sanitize_header_value(value, max_length=300)
        if not cleaned:
            raise ValueError("Summary must not be empty")
        return cleaned

    @field_validator("start", "end")
    @classmethod
    def _normalize_datetime_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @field_validator("attendees")
    @classmethod
    def _validate_attendees(cls, value: list[str]) -> list[str]:
        return [_sanitize_address(item) for item in value]

    @field_validator("description")
    @classmethod
    def _normalize_description(cls, value: str) -> str:
        return value.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")

    @field_validator("calendar_id")
    @classmethod
    def _sanitize_calendar_id(cls, value: str) -> str:
        cleaned = sanitize_header_value(value, max_length=128)
        if not cleaned:
            raise ValueError("calendar_id must not be empty")
        return cleaned

    @model_validator(mode="after")
    def _validate_time_order(self) -> CreateCalendarEventPayload:
        if self.end <= self.start:
            raise ValueError("end must be after start")
        return self


_ACTION_SCHEMAS: dict[str, type[BaseModel]] = {
    "send_email": SendEmailPayload,
    "draft_email": DraftEmailPayload,
    "create_calendar_event": CreateCalendarEventPayload,
}


def validate_action_payload(action_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Validate and canonicalize an approval action payload into JSON-serializable form."""
    schema = _ACTION_SCHEMAS.get(action_type)
    if schema is None:
        raise ValidationError(
            f"Unsupported action_type '{action_type}'",
            code="invalid_action_type",
            details={"allowed": sorted(_ACTION_SCHEMAS)},
        )
    if not isinstance(payload, dict):
        raise ValidationError(
            "Action payload must be a JSON object",
            code="invalid_action_payload",
        )
    try:
        validated = schema.model_validate(payload)
    except PydanticValidationError as exc:
        raise ValidationError(
            "Action payload failed schema validation",
            code="invalid_action_payload",
            details={"errors": exc.errors(include_url=False, include_context=False)},
        ) from exc

    return validated.model_dump(mode="json")


def create_approval_item(
    db: Session,
    *,
    account_id: str,
    source_email_id: str | None,
    action_type: str,
    payload: dict[str, Any],
    idempotency_key: str | None,
    actor_type: str,
    actor_id: str,
) -> ApprovalItem:
    """Validate, prompt-injection guard, hash, and persist a pending ApprovalItem."""
    if not _is_valid_uuid(account_id):
        raise NotFoundError("OAuth account not found", code="account_not_found")
    account = db.get(OAuthAccount, account_id)
    if account is None:
        raise NotFoundError("OAuth account not found", code="account_not_found")

    if source_email_id is not None:
        if not _is_valid_uuid(source_email_id):
            raise NotFoundError("Email not found", code="email_not_found")
        email = db.get(Email, source_email_id)
        if email is None:
            raise NotFoundError("Email not found", code="email_not_found")
        if email.account_id != account_id:
            raise ValidationError(
                "Source email does not belong to the specified account",
                code="account_mismatch",
            )
        classification = db.execute(
            select(EmailClassification).where(EmailClassification.email_id == source_email_id)
        ).scalar_one_or_none()
        if (
            classification is not None
            and classification.prompt_injection_suspected
            and actor_type != "user"
        ):
            record_audit_event(
                db,
                actor_type=actor_type,
                actor_id=actor_id,
                action="prompt_injection_action_blocked",
                resource_type="email",
                resource_id=email.id,
                metadata={
                    "account_id": account_id,
                    "action_type": action_type,
                },
            )
            db.commit()
            raise SecurityError(
                "Cannot propose automated actions for suspected prompt-injection email",
                code="prompt_injection_action_blocked",
                status_code=403,
            )

    normalized_payload = validate_action_payload(action_type, payload)
    payload_sha256 = approval_digest(account_id, action_type, normalized_payload)

    if idempotency_key is not None and idempotency_key.strip():
        resolved_key = _bounded_idempotency_key(idempotency_key.strip())
        existing = db.execute(
            select(ApprovalItem).where(ApprovalItem.idempotency_key == resolved_key)
        ).scalar_one_or_none()
        if existing is not None:
            if existing.payload_sha256 != payload_sha256:
                raise ConflictError(
                    "Approval key reused for a different action", code="approval_key_conflict"
                )
            return existing
    else:
        resolved_key = f"approval:{uuid.uuid4().hex}"

    item = ApprovalItem(
        account_id=account_id,
        source_email_id=source_email_id,
        action_type=action_type,
        payload_json=normalized_payload,
        payload_sha256=payload_sha256,
        status="pending",
        idempotency_key=resolved_key,
    )
    try:
        with db.begin_nested():
            db.add(item)
            db.flush()
    except IntegrityError:
        raced = db.execute(
            select(ApprovalItem).where(ApprovalItem.idempotency_key == resolved_key)
        ).scalar_one_or_none()
        if raced is None:
            raise
        if raced.payload_sha256 != payload_sha256:
            raise ConflictError(
                "Approval key reused for a different action", code="approval_key_conflict"
            )
        return raced

    record_audit_event(
        db,
        actor_type=actor_type,
        actor_id=actor_id,
        action="approval_created",
        resource_type="approval_item",
        resource_id=item.id,
        payload=normalized_payload,
        metadata={
            "account_id": account_id,
            "source_email_id": source_email_id,
            "action_type": action_type,
            "idempotency_key": resolved_key,
            "status": item.status,
        },
    )
    db.commit()
    db.refresh(item)
    return item


def list_approval_items(
    db: Session,
    *,
    status: str | None = None,
    action_type: str | None = None,
    account_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[ApprovalItem]:
    """List approval items filtered by optional status, action_type, and account_id."""
    stmt = select(ApprovalItem)
    if status is not None:
        stmt = stmt.where(ApprovalItem.status == status)
    if action_type is not None:
        stmt = stmt.where(ApprovalItem.action_type == action_type)
    if account_id is not None:
        if not _is_valid_uuid(account_id):
            return []
        stmt = stmt.where(ApprovalItem.account_id == account_id)

    stmt = stmt.order_by(ApprovalItem.created_at.desc()).limit(limit).offset(offset)
    return list(db.execute(stmt).scalars().all())


def approval_digest(account_id: str, action_type: str, payload: dict[str, Any]) -> str:
    return compute_payload_sha256(
        {"account_id": account_id, "action_type": action_type, "payload": payload}
    )


def get_approval_item(db: Session, approval_id: str) -> ApprovalItem:
    """Fetch a single ApprovalItem by UUID or raise NotFoundError."""
    if not _is_valid_uuid(approval_id):
        raise NotFoundError("Approval item not found", code="approval_not_found")
    item = db.get(ApprovalItem, approval_id)
    if item is None:
        raise NotFoundError("Approval item not found", code="approval_not_found")
    return item


def approve_item(
    db: Session,
    *,
    approval_id: str,
    decided_by: str,
    reason: str | None = None,
) -> ApprovalItem:
    """Verify payload integrity and atomically transition a pending item to approved."""
    item = get_approval_item(db, approval_id)
    if item.status != "pending":
        raise ConflictError(
            f"Cannot approve item in status '{item.status}'",
            code="invalid_approval_state",
            details={"status": item.status},
        )

    actual_sha256 = approval_digest(item.account_id, item.action_type, item.payload_json)
    if not hmac.compare_digest(actual_sha256, item.payload_sha256):
        record_audit_event(
            db,
            actor_type="user",
            actor_id=decided_by,
            action="approval_tamper_detected",
            resource_type="approval_item",
            resource_id=item.id,
            metadata={
                "account_id": item.account_id,
                "action_type": item.action_type,
                "expected_sha256": item.payload_sha256,
                "actual_sha256": actual_sha256,
                "stage": "approve",
            },
        )
        db.commit()
        raise SecurityError(
            "Payload checksum mismatch; approval blocked",
            code="payload_tamper_detected",
            status_code=403,
        )

    now = datetime.now(UTC)
    clean_reason = reason.strip() if reason and reason.strip() else None
    result = cast(
        CursorResult[Any],
        db.execute(
            update(ApprovalItem)
            .where(ApprovalItem.id == item.id, ApprovalItem.status == "pending")
            .values(
                status="approved",
                decided_by=decided_by,
                decided_at=now,
                decision_reason=clean_reason,
                updated_at=now,
            )
        ),
    )
    if result.rowcount != 1:
        db.rollback()
        refreshed = get_approval_item(db, approval_id)
        raise ConflictError(
            f"Cannot approve item in status '{refreshed.status}'",
            code="invalid_approval_state",
            details={"status": refreshed.status},
        )

    db.refresh(item)
    record_audit_event(
        db,
        actor_type="user",
        actor_id=decided_by,
        action="approval_approved",
        resource_type="approval_item",
        resource_id=item.id,
        payload=item.payload_json,
        metadata={
            "account_id": item.account_id,
            "action_type": item.action_type,
            "reason": clean_reason,
        },
    )
    db.commit()
    db.refresh(item)
    return item


def reject_item(
    db: Session,
    *,
    approval_id: str,
    decided_by: str,
    reason: str | None = None,
) -> ApprovalItem:
    """Atomically transition a pending approval item to rejected."""
    item = get_approval_item(db, approval_id)
    if item.status != "pending":
        raise ConflictError(
            f"Cannot reject item in status '{item.status}'",
            code="invalid_approval_state",
            details={"status": item.status},
        )

    now = datetime.now(UTC)
    clean_reason = reason.strip() if reason and reason.strip() else None
    result = cast(
        CursorResult[Any],
        db.execute(
            update(ApprovalItem)
            .where(ApprovalItem.id == item.id, ApprovalItem.status == "pending")
            .values(
                status="rejected",
                decided_by=decided_by,
                decided_at=now,
                decision_reason=clean_reason,
                updated_at=now,
            )
        ),
    )
    if result.rowcount != 1:
        db.rollback()
        refreshed = get_approval_item(db, approval_id)
        raise ConflictError(
            f"Cannot reject item in status '{refreshed.status}'",
            code="invalid_approval_state",
            details={"status": refreshed.status},
        )

    db.refresh(item)
    record_audit_event(
        db,
        actor_type="user",
        actor_id=decided_by,
        action="approval_rejected",
        resource_type="approval_item",
        resource_id=item.id,
        metadata={
            "account_id": item.account_id,
            "action_type": item.action_type,
            "reason": clean_reason,
        },
    )
    db.commit()
    db.refresh(item)
    return item


def enqueue_approval_execution(
    db: Session,
    queue: RedisJobQueue,
    *,
    approval_id: str,
    actor_id: str,
    enqueue: bool = True,
) -> Job:
    """Verify approved state and idempotently create/enqueue an execute_approval Job."""
    item = get_approval_item(db, approval_id)
    if item.status in {"pending", "rejected"}:
        record_audit_event(
            db,
            actor_type="user",
            actor_id=actor_id,
            action="unapproved_execution_blocked",
            resource_type="approval_item",
            resource_id=item.id,
            metadata={
                "account_id": item.account_id,
                "action_type": item.action_type,
                "status": item.status,
                "stage": "enqueue",
            },
        )
        db.commit()
        raise SecurityError(
            f"Cannot execute approval item in status '{item.status}'",
            code="unapproved_execution_blocked",
            status_code=403,
            details={"status": item.status},
        )

    if item.status != "approved":
        raise ConflictError(
            f"Approval item is not executable in status '{item.status}'",
            code="approval_not_executable",
            details={"status": item.status},
        )

    exec_key = _bounded_idempotency_key(f"exec_approval:{item.id}:{item.idempotency_key}")
    job, created = create_or_get_job(
        db,
        job_type="execute_approval",
        account_id=item.account_id,
        payload={
            "approval_id": item.id,
            "action_type": item.action_type,
        },
        idempotency_key=exec_key,
    )
    if created:
        record_audit_event(
            db,
            actor_type="user",
            actor_id=actor_id,
            action="approval_execution_enqueued",
            resource_type="approval_item",
            resource_id=item.id,
            metadata={
                "job_id": job.id,
                "account_id": item.account_id,
                "action_type": item.action_type,
                "idempotency_key": job.idempotency_key,
            },
        )
        db.commit()
        db.refresh(job)
        if enqueue:
            queue.enqueue(job.id)
    return job
