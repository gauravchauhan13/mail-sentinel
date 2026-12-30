"""Ingested email listing and detail endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import SessionData, get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.errors import NotFoundError
from app.db.models import Email, EmailClassification
from app.db.workspace import get_db
from app.services.analyzer import analyze_email_record

router = APIRouter(prefix="/emails", tags=["emails"])


class EmailClassificationSummary(BaseModel):
    """Serialized representation of an EmailClassification result."""

    model_config = ConfigDict(from_attributes=True)

    category: str
    priority: str
    requires_reply: bool
    meeting_intent: bool
    prompt_injection_suspected: bool
    injection_signals_json: list[Any]
    confidence: float
    rationale: str
    model_version: str
    proposed_reply_subject: str | None = None
    proposed_reply_body: str | None = None
    created_at: datetime


class EmailSummary(BaseModel):
    """Serialized representation of a sanitized ingested Email."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    account_id: str
    provider_message_id: str
    thread_id: str
    sender: str
    recipients_json: dict[str, Any]
    subject: str
    body_sanitized: str
    snippet: str
    received_at: datetime
    raw_headers_subset_json: dict[str, Any]
    created_at: datetime
    classification: EmailClassificationSummary | None = None


@router.get("", response_model=list[EmailSummary])
def list_emails(
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    account_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[EmailSummary]:
    """List ingested emails ordered by most recent received_at."""
    del user
    stmt = select(Email)
    if account_id is not None:
        try:
            uuid.UUID(account_id)
        except ValueError:
            return []
        stmt = stmt.where(Email.account_id == account_id)
    stmt = (
        stmt.order_by(Email.received_at.desc(), Email.created_at.desc()).limit(limit).offset(offset)
    )
    emails = db.execute(stmt).scalars().all()
    if not emails:
        return []
    email_ids = [email.id for email in emails]
    classifications = (
        db.execute(select(EmailClassification).where(EmailClassification.email_id.in_(email_ids)))
        .scalars()
        .all()
    )
    by_email_id = {
        cls.email_id: EmailClassificationSummary.model_validate(cls) for cls in classifications
    }
    return [
        EmailSummary.model_validate(email).model_copy(
            update={"classification": by_email_id.get(email.id)}
        )
        for email in emails
    ]


@router.get("/{email_id}", response_model=EmailSummary)
def get_email(
    email_id: str,
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> EmailSummary:
    """Return a single ingested email by identifier."""
    del user
    try:
        uuid.UUID(email_id)
    except ValueError as exc:
        raise NotFoundError("Email not found", code="email_not_found") from exc
    email = db.get(Email, email_id)
    if email is None:
        raise NotFoundError("Email not found", code="email_not_found")
    cls = db.execute(
        select(EmailClassification).where(EmailClassification.email_id == email.id)
    ).scalar_one_or_none()
    summary = EmailSummary.model_validate(email)
    if cls is not None:
        summary = summary.model_copy(
            update={"classification": EmailClassificationSummary.model_validate(cls)}
        )
    return summary


@router.post("/{email_id}/analyze")
def analyze_email(
    email_id: str,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Run (or re-run) sanitized, isolated LLM triage and task extraction on an email."""
    return analyze_email_record(
        db,
        email_id=email_id,
        settings=settings,
        actor_id=user.username,
    )
