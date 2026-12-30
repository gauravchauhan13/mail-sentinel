"""Calendar availability lookup and meeting slot proposal endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.auth import SessionData, get_current_user, require_csrf
from app.core.config import Settings, get_settings
from app.core.errors import NotFoundError, ValidationError
from app.db.models import OAuthAccount
from app.db.workspace import get_db
from app.providers.factory import get_calendar_provider
from app.providers.protocols import FreeBusyInterval
from app.services.calendar_slots import ProposedSlot, propose_meeting_slots
from app.services.tokens import access_token_for

router = APIRouter(prefix="/calendar", tags=["calendar"])


class FreeBusyResponse(BaseModel):
    """Busy intervals returned by the calendar provider for an account window."""

    account_id: str
    calendar_id: str
    time_min: datetime
    time_max: datetime
    busy_intervals: list[FreeBusyInterval]


class ProposeSlotsRequest(BaseModel):
    """Request payload for proposing candidate meeting slots."""

    account_id: str
    window_start: datetime
    window_end: datetime
    duration_minutes: int = Field(default=30, ge=15, le=240)
    timezone: str = "UTC"
    max_slots: int = Field(default=5, ge=1, le=20)
    calendar_id: str = "primary"
    working_hours_start: int | None = Field(default=None, ge=0, le=23)
    working_hours_end: int | None = Field(default=None, ge=1, le=24)
    buffer_minutes: int | None = Field(default=None, ge=0, le=120)


class ProposeSlotsResponse(BaseModel):
    """Proposed non-overlapping meeting slots alongside underlying busy intervals."""

    slots: list[ProposedSlot]
    busy_intervals: list[FreeBusyInterval]


def _resolve_account_access_token(db: Session, account_id: str, settings: Settings) -> str:
    try:
        uuid.UUID(account_id)
    except ValueError as exc:
        raise NotFoundError("OAuth account not found", code="account_not_found") from exc
    account = db.get(OAuthAccount, account_id)
    if account is None:
        raise NotFoundError("OAuth account not found", code="account_not_found")
    return access_token_for(db, account, settings)


@router.get("/freebusy", response_model=FreeBusyResponse)
def get_freebusy(
    account_id: str,
    time_min: datetime,
    time_max: datetime,
    user: Annotated[SessionData, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    calendar_id: str = "primary",
) -> FreeBusyResponse:
    """Fetch busy intervals for an OAuth account calendar within [time_min, time_max]."""
    del user
    if time_max <= time_min:
        raise ValidationError("time_max must be after time_min", code="invalid_time_window")
    access_token = _resolve_account_access_token(db, account_id, settings)
    provider = get_calendar_provider(settings)
    busy_intervals = provider.get_free_busy(
        access_token=access_token,
        time_min=time_min,
        time_max=time_max,
        calendar_id=calendar_id,
    )
    return FreeBusyResponse(
        account_id=account_id,
        calendar_id=calendar_id,
        time_min=time_min,
        time_max=time_max,
        busy_intervals=busy_intervals,
    )


@router.post("/propose-slots", response_model=ProposeSlotsResponse)
def post_propose_slots(
    payload: ProposeSlotsRequest,
    user: Annotated[SessionData, Depends(require_csrf)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ProposeSlotsResponse:
    """Query account free/busy windows and propose DST-aware meeting slots."""
    del user
    if payload.window_end <= payload.window_start:
        raise ValidationError(
            "window_end must be after window_start",
            code="invalid_time_window",
        )
    access_token = _resolve_account_access_token(db, payload.account_id, settings)
    provider = get_calendar_provider(settings)
    busy_intervals = provider.get_free_busy(
        access_token=access_token,
        time_min=payload.window_start,
        time_max=payload.window_end,
        calendar_id=payload.calendar_id,
    )
    slots = propose_meeting_slots(
        busy_intervals=busy_intervals,
        window_start=payload.window_start,
        window_end=payload.window_end,
        duration_minutes=payload.duration_minutes,
        working_hours_start=(
            payload.working_hours_start
            if payload.working_hours_start is not None
            else settings.working_hours_start
        ),
        working_hours_end=(
            payload.working_hours_end
            if payload.working_hours_end is not None
            else settings.working_hours_end
        ),
        buffer_minutes=(
            payload.buffer_minutes
            if payload.buffer_minutes is not None
            else settings.meeting_buffer_minutes
        ),
        timezone_name=payload.timezone,
        max_slots=payload.max_slots,
    )
    return ProposeSlotsResponse(slots=slots, busy_intervals=busy_intervals)
