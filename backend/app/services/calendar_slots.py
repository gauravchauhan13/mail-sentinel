"""DST-aware calendar meeting slot proposal engine."""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel

from app.core.errors import ValidationError
from app.providers.protocols import FreeBusyInterval

_STEP_MINUTES = 15


class ProposedSlot(BaseModel):
    """Candidate meeting slot represented in UTC and requested local timezone."""

    start: datetime
    end: datetime
    timezone: str
    local_start: str
    local_end: str


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _merge_intervals(intervals: list[tuple[datetime, datetime]]) -> list[tuple[datetime, datetime]]:
    if not intervals:
        return []
    ordered = sorted(intervals, key=lambda pair: (pair[0], pair[1]))
    merged: list[tuple[datetime, datetime]] = [ordered[0]]
    for start, end in ordered[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _local_boundary_utc(target_date: date, hour: int, tz: ZoneInfo) -> datetime:
    if hour == 24:
        local_dt = datetime.combine(target_date + timedelta(days=1), time(0, 0), tzinfo=tz)
    else:
        local_dt = datetime.combine(target_date, time(hour, 0), tzinfo=tz)
    return local_dt.astimezone(UTC)


def _align_up(candidate: datetime, anchor: datetime, step: timedelta) -> datetime:
    elapsed = (candidate - anchor).total_seconds()
    step_seconds = step.total_seconds()
    remainder = elapsed % step_seconds
    if remainder == 0:
        return candidate
    return candidate + timedelta(seconds=step_seconds - remainder)


def propose_meeting_slots(
    *,
    busy_intervals: list[FreeBusyInterval],
    window_start: datetime,
    window_end: datetime,
    duration_minutes: int = 30,
    working_hours_start: int = 9,
    working_hours_end: int = 17,
    buffer_minutes: int = 15,
    timezone_name: str = "UTC",
    max_slots: int = 5,
) -> list[ProposedSlot]:
    """Propose non-overlapping weekday working-hour slots avoiding busy intervals and buffers."""
    if duration_minutes < 15:
        raise ValidationError(
            "duration_minutes must be at least 15",
            code="invalid_duration",
        )
    if not (0 <= working_hours_start < working_hours_end <= 24):
        raise ValidationError(
            "working hours must satisfy 0 <= working_hours_start < working_hours_end <= 24",
            code="invalid_working_hours",
        )
    if buffer_minutes < 0:
        raise ValidationError(
            "buffer_minutes must be non-negative",
            code="invalid_buffer",
        )
    if max_slots < 1:
        raise ValidationError(
            "max_slots must be at least 1",
            code="invalid_max_slots",
        )

    try:
        tz = ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, ValueError, KeyError) as exc:
        raise ValidationError(
            f"Invalid timezone '{timezone_name}'",
            code="invalid_timezone",
        ) from exc

    win_start_utc = _ensure_utc(window_start)
    win_end_utc = _ensure_utc(window_end)
    if win_end_utc <= win_start_utc:
        return []

    buffer_delta = timedelta(minutes=buffer_minutes)
    expanded_busy = _merge_intervals(
        [
            (_ensure_utc(item.start) - buffer_delta, _ensure_utc(item.end) + buffer_delta)
            for item in busy_intervals
            if _ensure_utc(item.end) > _ensure_utc(item.start)
        ]
    )

    duration = timedelta(minutes=duration_minutes)
    step = timedelta(minutes=_STEP_MINUTES)
    slots: list[ProposedSlot] = []

    current_date = win_start_utc.astimezone(tz).date()
    last_date = win_end_utc.astimezone(tz).date()

    while current_date <= last_date and len(slots) < max_slots:
        if current_date.weekday() < 5:
            day_start_utc = _local_boundary_utc(current_date, working_hours_start, tz)
            day_end_utc = _local_boundary_utc(current_date, working_hours_end, tz)

            effective_start = max(day_start_utc, win_start_utc)
            effective_end = min(day_end_utc, win_end_utc)
            if effective_start < effective_end:
                cursor = _align_up(effective_start, day_start_utc, step)
                while cursor + duration <= effective_end and len(slots) < max_slots:
                    candidate_end = cursor + duration
                    blocking_end: datetime | None = None
                    for busy_start, busy_end in expanded_busy:
                        if busy_end <= cursor:
                            continue
                        if busy_start >= candidate_end:
                            break
                        blocking_end = busy_end
                        break

                    if blocking_end is not None:
                        cursor = _align_up(max(cursor + step, blocking_end), day_start_utc, step)
                        continue

                    slots.append(
                        ProposedSlot(
                            start=cursor,
                            end=candidate_end,
                            timezone=timezone_name,
                            local_start=cursor.astimezone(tz).isoformat(),
                            local_end=candidate_end.astimezone(tz).isoformat(),
                        )
                    )
                    cursor += step

        current_date += timedelta(days=1)

    return slots
