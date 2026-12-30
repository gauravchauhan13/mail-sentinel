"""Google Calendar REST API client implementing the CalendarProvider protocol."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from app.core.errors import ProviderError
from app.providers.google_oauth import (
    managed_http_client,
    map_google_transport_error,
    raise_for_google_response,
)
from app.providers.protocols import FreeBusyInterval, ProviderExecutionResult

CALENDAR_API_BASE = "https://www.googleapis.com/calendar/v3"


def _to_rfc3339(dt: datetime) -> str:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC).isoformat()
    return dt.astimezone(UTC).isoformat()


def _parse_rfc3339(raw: str) -> datetime:
    normalized = raw.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(normalized)
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


class GoogleCalendarClient:
    """Google Calendar REST API implementation of CalendarProvider."""

    def __init__(
        self,
        *,
        timeout: float = 15.0,
        http_client: httpx.Client | None = None,
        base_url: str = CALENDAR_API_BASE,
    ) -> None:
        self._timeout = timeout
        self._http_client = http_client
        self._base_url = base_url.rstrip("/")

    def _request_json(
        self,
        client: httpx.Client,
        method: str,
        path: str,
        *,
        access_token: str,
        operation: str,
        json_body: dict[str, Any],
    ) -> dict[str, Any]:
        url = f"{self._base_url}{path}"
        try:
            response = client.request(
                method,
                url,
                headers={"Authorization": f"Bearer {access_token}"},
                json=json_body,
            )
        except httpx.HTTPError as exc:
            raise map_google_transport_error(
                exc,
                provider_name="Google Calendar",
                operation=operation,
            ) from exc
        raise_for_google_response(
            response,
            provider_name="Google Calendar",
            operation=operation,
        )
        data = response.json()
        if not isinstance(data, dict):
            raise ProviderError(
                f"Google Calendar {operation} returned invalid JSON object",
                code="google_calendar_invalid_payload",
                status_code=502,
                transient=False,
            )
        return data

    def get_free_busy(
        self,
        *,
        access_token: str,
        time_min: datetime,
        time_max: datetime,
        calendar_id: str = "primary",
    ) -> list[FreeBusyInterval]:
        """Query busy time windows via Google Calendar freeBusy endpoint."""
        with managed_http_client(self._http_client, timeout=self._timeout) as client:
            data = self._request_json(
                client,
                "POST",
                "/freeBusy",
                access_token=access_token,
                operation="get_free_busy",
                json_body={
                    "timeMin": _to_rfc3339(time_min),
                    "timeMax": _to_rfc3339(time_max),
                    "items": [{"id": calendar_id}],
                },
            )

        calendars = data.get("calendars", {})
        cal_data = calendars.get(calendar_id, {}) if isinstance(calendars, dict) else {}
        busy_entries = cal_data.get("busy", []) if isinstance(cal_data, dict) else []
        intervals: list[FreeBusyInterval] = []
        for entry in busy_entries:
            if not isinstance(entry, dict):
                continue
            start_raw = entry.get("start")
            end_raw = entry.get("end")
            if isinstance(start_raw, str) and isinstance(end_raw, str):
                intervals.append(
                    FreeBusyInterval(
                        start=_parse_rfc3339(start_raw),
                        end=_parse_rfc3339(end_raw),
                    )
                )
        return intervals

    def create_event(
        self,
        *,
        access_token: str,
        summary: str,
        start: datetime,
        end: datetime,
        attendees: list[str],
        description: str = "",
        idempotency_key: str,
        calendar_id: str = "primary",
    ) -> ProviderExecutionResult:
        """Create a Google Calendar event tagged with a private idempotency key."""
        encoded_calendar_id = quote(calendar_id, safe="")
        with managed_http_client(self._http_client, timeout=self._timeout) as client:
            data = self._request_json(
                client,
                "POST",
                f"/calendars/{encoded_calendar_id}/events",
                access_token=access_token,
                operation="create_event",
                json_body={
                    "summary": summary,
                    "description": description,
                    "start": {"dateTime": _to_rfc3339(start)},
                    "end": {"dateTime": _to_rfc3339(end)},
                    "attendees": [{"email": address} for address in attendees],
                    "extendedProperties": {
                        "private": {"idempotency_key": idempotency_key},
                    },
                },
            )
        return ProviderExecutionResult(
            external_ref_id=str(data.get("id", "")),
            status="event_created",
            details={
                "calendar_id": calendar_id,
                "html_link": data.get("htmlLink"),
                "idempotency_key": idempotency_key,
            },
        )
