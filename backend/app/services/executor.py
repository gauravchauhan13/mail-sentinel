"""Safe atomic execution engine for approved HITL side-effect items."""

from __future__ import annotations

import hmac
import uuid
from datetime import UTC, datetime
from typing import Any, cast

import httpx
from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.errors import ConflictError, NotFoundError, ProviderError, SecurityError
from app.core.logging import redact_secrets
from app.db.models import ApprovalItem, OAuthAccount
from app.providers.factory import get_calendar_provider, get_mail_provider
from app.providers.protocols import CalendarProvider, MailProvider
from app.services.approvals import (
    CreateCalendarEventPayload,
    DraftEmailPayload,
    SendEmailPayload,
    approval_digest,
)
from app.services.audit import record_audit_event
from app.services.tokens import access_token_for


def _is_valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return True


def _redact_error(exc: Exception) -> str:
    redacted = redact_secrets(str(exc))
    return redacted if isinstance(redacted, str) else str(redacted)


def _is_delivery_uncertain(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, httpx.TimeoutException)):
        return True
    if isinstance(exc, ProviderError):
        if exc.details.get("delivery_uncertain"):
            return True
        haystack = f"{exc.code} {exc.message} {exc.details}".lower()
        return "timeout" in haystack or "delivery_uncertain" in haystack
    return False


def execute_approval_item(
    db: Session,
    *,
    approval_id: str,
    settings: Settings,
    mail_provider: MailProvider | None = None,
    calendar_provider: CalendarProvider | None = None,
    actor_id: str = "worker",
) -> dict[str, Any]:
    """Atomically claim, verify checksum, decrypt token, and execute an approved action."""
    if not _is_valid_uuid(approval_id):
        raise NotFoundError("Approval item not found", code="approval_not_found")

    action = db.scalar(select(ApprovalItem.action_type).where(ApprovalItem.id == approval_id))
    if action and not settings.writes_allowed(action):
        raise SecurityError("Provider writes are paused", code="writes_paused", status_code=403)
    claim_token = uuid.uuid4().hex
    now = datetime.now(UTC)
    claim_stmt = (
        update(ApprovalItem)
        .where(
            ApprovalItem.id == approval_id,
            ApprovalItem.status == "approved",
            ApprovalItem.delivery_uncertain.is_(False),
            ApprovalItem.action_type == action,
            ApprovalItem.claim_token.is_(None),
        )
        .values(
            claim_token=claim_token,
            claimed_at=now,
            execution_attempts=ApprovalItem.execution_attempts + 1,
            updated_at=now,
        )
    )
    claim_result = cast(CursorResult[Any], db.execute(claim_stmt))
    if claim_result.rowcount != 1:
        db.rollback()
        existing = db.get(ApprovalItem, approval_id)
        if existing is None:
            raise NotFoundError("Approval item not found", code="approval_not_found")
        if existing.status == "executed":
            return {
                "approval_id": existing.id,
                "status": "already_executed",
                "external_ref_id": existing.external_ref_id,
            }
        if existing.claim_token is not None:
            raise ConflictError(
                "Approval item is currently claimed by another worker",
                code="approval_already_claimed",
            )
        record_audit_event(
            db,
            actor_type="worker",
            actor_id=actor_id,
            action="unapproved_execution_blocked",
            resource_type="approval_item",
            resource_id=existing.id,
            metadata={
                "account_id": existing.account_id,
                "action_type": existing.action_type,
                "status": existing.status,
                "delivery_uncertain": existing.delivery_uncertain,
                "stage": "execute",
            },
        )
        db.commit()
        raise SecurityError(
            "Approval item is not in approved state",
            code="unapproved_execution_blocked",
            status_code=403,
            details={"status": existing.status},
        )

    db.commit()
    item = db.get(ApprovalItem, approval_id)
    if item is None:
        raise NotFoundError("Approval item not found", code="approval_not_found")

    actual_sha256 = approval_digest(item.account_id, item.action_type, item.payload_json)
    if not hmac.compare_digest(actual_sha256, item.payload_sha256):
        tamper_time = datetime.now(UTC)
        item.status = "failed"
        item.last_error = "payload_checksum_mismatch"
        item.claim_token = None
        item.updated_at = tamper_time
        record_audit_event(
            db,
            actor_type="worker",
            actor_id=actor_id,
            action="approval_tamper_detected",
            resource_type="approval_item",
            resource_id=item.id,
            metadata={
                "account_id": item.account_id,
                "action_type": item.action_type,
                "expected_sha256": item.payload_sha256,
                "actual_sha256": actual_sha256,
                "stage": "execute",
            },
        )
        db.commit()
        raise SecurityError(
            "Payload checksum mismatch; execution blocked",
            code="payload_tamper_detected",
            status_code=403,
        )

    dispatched = False
    try:
        account = db.get(OAuthAccount, item.account_id)
        if account is None:
            raise NotFoundError("OAuth account not found", code="account_not_found")

        access_token = access_token_for(db, account, settings)

        if item.action_type == "send_email":
            email_payload = SendEmailPayload.model_validate(item.payload_json)
            provider = mail_provider if mail_provider is not None else get_mail_provider(settings)
            dispatched = True
            result = provider.send_message(
                access_token=access_token,
                to=email_payload.to,
                subject=email_payload.subject,
                body=email_payload.body,
                thread_id=email_payload.thread_id,
                idempotency_key=item.idempotency_key,
            )
        elif item.action_type == "draft_email":
            draft_payload = DraftEmailPayload.model_validate(item.payload_json)
            provider = mail_provider if mail_provider is not None else get_mail_provider(settings)
            dispatched = True
            result = provider.create_draft(
                access_token=access_token,
                to=draft_payload.to,
                subject=draft_payload.subject,
                body=draft_payload.body,
                thread_id=draft_payload.thread_id,
                idempotency_key=item.idempotency_key,
            )
        elif item.action_type == "create_calendar_event":
            event_payload = CreateCalendarEventPayload.model_validate(item.payload_json)
            cal_provider = (
                calendar_provider
                if calendar_provider is not None
                else get_calendar_provider(settings)
            )
            dispatched = True
            result = cal_provider.create_event(
                access_token=access_token,
                summary=event_payload.summary,
                start=event_payload.start,
                end=event_payload.end,
                attendees=event_payload.attendees,
                description=event_payload.description,
                idempotency_key=item.idempotency_key,
                calendar_id=event_payload.calendar_id,
            )
        else:
            raise SecurityError(
                f"Unsupported approval action_type '{item.action_type}'",
                code="invalid_action_type",
                status_code=403,
            )
        if not result.external_ref_id.strip():
            raise ProviderError(
                "Provider omitted delivery identifier", code="delivery_uncertain", transient=False
            )
    except Exception as exc:
        err_text = _redact_error(exc)
        fail_time = datetime.now(UTC)
        item.status = (
            "approved"
            if not dispatched and isinstance(exc, ProviderError) and exc.transient
            else "failed"
        )
        item.last_error = err_text
        item.claim_token = None
        item.updated_at = fail_time

        if dispatched and (
            _is_delivery_uncertain(exc)
            or not isinstance(exc, ProviderError)
            or exc.status_code >= 500
        ):
            item.delivery_uncertain = True
            record_audit_event(
                db,
                actor_type="worker",
                actor_id=actor_id,
                action="approval_delivery_uncertain",
                resource_type="approval_item",
                resource_id=item.id,
                metadata={
                    "account_id": item.account_id,
                    "action_type": item.action_type,
                    "error": err_text,
                    "error_type": type(exc).__name__,
                    "execution_attempts": item.execution_attempts,
                },
            )
            db.commit()
            raise ProviderError(
                f"Delivery uncertain after provider dispatch: {err_text}",
                code="delivery_uncertain",
                status_code=504,
                details={
                    "approval_id": item.id,
                    "delivery_uncertain": True,
                },
                transient=False,
            ) from exc

        record_audit_event(
            db,
            actor_type="worker",
            actor_id=actor_id,
            action="approval_execution_failed",
            resource_type="approval_item",
            resource_id=item.id,
            metadata={
                "account_id": item.account_id,
                "action_type": item.action_type,
                "error": err_text,
                "error_type": type(exc).__name__,
                "execution_attempts": item.execution_attempts,
            },
        )
        db.commit()
        raise

    done_time = datetime.now(UTC)
    item.status = "executed"
    item.external_ref_id = result.external_ref_id
    item.executed_at = done_time
    item.claim_token = None
    item.last_error = None
    item.updated_at = done_time
    record_audit_event(
        db,
        actor_type="worker",
        actor_id=actor_id,
        action="approval_executed",
        resource_type="approval_item",
        resource_id=item.id,
        payload=item.payload_json,
        metadata={
            "account_id": item.account_id,
            "action_type": item.action_type,
            "external_ref_id": result.external_ref_id,
            "provider_status": result.status,
            "idempotency_key": item.idempotency_key,
            "execution_attempts": item.execution_attempts,
        },
    )
    db.commit()
    return {
        "approval_id": item.id,
        "status": "executed",
        "external_ref_id": result.external_ref_id,
    }
