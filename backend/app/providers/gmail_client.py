"""Gmail REST API client implementing the MailProvider protocol."""

from __future__ import annotations

import base64
import email.utils
from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Any

import httpx

from app.core.errors import ProviderError
from app.core.logging import get_logger
from app.providers.google_oauth import (
    managed_http_client,
    map_google_transport_error,
    raise_for_google_response,
)
from app.providers.protocols import (
    ProviderEmailList,
    ProviderExecutionResult,
    ProviderMessage,
)

logger = get_logger(__name__)

GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
_RETAINED_HEADERS = {
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "reply-to",
    "in-reply-to",
    "references",
}


def _decode_base64url(data: str) -> str:
    padded = data + ("=" * (-len(data) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")


def _extract_body_text(payload: dict[str, Any]) -> str:
    mime_type = str(payload.get("mimeType", "")).lower()
    body = payload.get("body")
    if isinstance(body, dict):
        raw_data = body.get("data")
        if isinstance(raw_data, str) and raw_data and mime_type in {"text/plain", "text/html"}:
            return _decode_base64url(raw_data)

    parts = payload.get("parts")
    if not isinstance(parts, list):
        return ""

    plain_candidate = ""
    html_candidate = ""
    for part in parts:
        if not isinstance(part, dict):
            continue
        part_mime = str(part.get("mimeType", "")).lower()
        text = _extract_body_text(part)
        if not text:
            continue
        if part_mime == "text/plain" or not part_mime.startswith("text/html"):
            if not plain_candidate:
                plain_candidate = text
        elif not html_candidate:
            html_candidate = text
    return plain_candidate or html_candidate


def _parse_headers(payload: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    raw_headers = payload.get("headers")
    if not isinstance(raw_headers, list):
        return headers
    for entry in raw_headers:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        value = entry.get("value")
        if isinstance(name, str) and isinstance(value, str) and name.lower() in _RETAINED_HEADERS:
            headers[name] = value
    return headers


def _header_value(headers: dict[str, str], name: str) -> str:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return ""


def _parse_recipients(headers: dict[str, str]) -> list[str]:
    raw_values = [
        value for key, value in headers.items() if key.lower() in {"to", "cc"} and value.strip()
    ]
    if not raw_values:
        return []
    return [addr for _, addr in email.utils.getaddresses(raw_values) if addr]


def _parse_received_at(raw_message: dict[str, Any], headers: dict[str, str]) -> datetime:
    internal_date = raw_message.get("internalDate")
    if isinstance(internal_date, (str, int)):
        try:
            timestamp_ms = int(internal_date)
            return datetime.fromtimestamp(timestamp_ms / 1000.0, tz=UTC)
        except (ValueError, OverflowError):
            pass

    date_header = _header_value(headers, "Date")
    if date_header:
        try:
            parsed = email.utils.parsedate_to_datetime(date_header)
            return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
        except (TypeError, ValueError):
            pass

    return datetime.now(UTC)


def _build_mime_base64url(
    *,
    to: list[str],
    subject: str,
    body: str,
    idempotency_key: str,
) -> str:
    msg = EmailMessage()
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg["X-Idempotency-Key"] = idempotency_key
    msg.set_content(body, subtype="plain", charset="utf-8")
    return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")


class GmailApiClient:
    """Gmail REST API implementation of MailProvider."""

    def __init__(
        self,
        *,
        timeout: float = 15.0,
        http_client: httpx.Client | None = None,
        base_url: str = GMAIL_API_BASE,
    ) -> None:
        self._timeout = timeout
        self._http_client = http_client
        self._base_url = base_url.rstrip("/")

    def _auth_headers(self, access_token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {access_token}"}

    def _request_json(
        self,
        client: httpx.Client,
        method: str,
        path: str,
        *,
        access_token: str,
        operation: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self._base_url}{path}"
        try:
            response = client.request(
                method,
                url,
                headers=self._auth_headers(access_token),
                params=params,
                json=json_body,
            )
        except httpx.HTTPError as exc:
            raise map_google_transport_error(
                exc,
                provider_name="Gmail",
                operation=operation,
            ) from exc
        if operation == "list_history" and response.status_code == 404:
            raise ProviderError(
                "Gmail historyId expired",
                code="gmail_history_expired",
                status_code=404,
                transient=False,
            )
        raise_for_google_response(response, provider_name="Gmail", operation=operation)
        data = response.json()
        if not isinstance(data, dict):
            raise ProviderError(
                f"Gmail {operation} returned invalid JSON object",
                code="gmail_invalid_payload",
                status_code=502,
                transient=False,
            )
        return data

    def _parse_message_payload(self, data: dict[str, Any]) -> ProviderMessage:
        payload = data.get("payload")
        payload_dict = payload if isinstance(payload, dict) else {}
        headers = _parse_headers(payload_dict)
        return ProviderMessage(
            provider_message_id=str(data.get("id", "")),
            thread_id=str(data.get("threadId", "")),
            sender=_header_value(headers, "From"),
            recipients=_parse_recipients(headers),
            subject=_header_value(headers, "Subject"),
            body_raw=_extract_body_text(payload_dict),
            snippet=str(data.get("snippet", "")),
            received_at=_parse_received_at(data, headers),
            headers_subset=headers,
        )

    def _fetch_message_with_client(
        self,
        client: httpx.Client,
        *,
        access_token: str,
        provider_message_id: str,
    ) -> ProviderMessage:
        data = self._request_json(
            client,
            "GET",
            f"/messages/{provider_message_id}",
            access_token=access_token,
            operation="get_message",
            params={"format": "full"},
        )
        return self._parse_message_payload(data)

    def list_incremental(
        self,
        *,
        access_token: str,
        history_id: str | None,
        max_results: int = 25,
    ) -> ProviderEmailList:
        """List new messages via history.list (incremental) or messages.list (initial)."""
        with managed_http_client(self._http_client, timeout=self._timeout) as client:
            message_ids: list[str] = []
            next_history_id = history_id or ""

            if history_id:
                params: dict[str, Any] = {
                    "startHistoryId": history_id,
                    "historyTypes": "messageAdded",
                    "maxResults": max_results,
                }
                seen: set[str] = set()
                pages: set[str] = set()
                while True:
                    data = self._request_json(
                        client,
                        "GET",
                        "/history",
                        access_token=access_token,
                        operation="list_history",
                        params=params,
                    )
                    for record in data.get("history", []):
                        if not isinstance(record, dict):
                            continue
                        for added in record.get("messagesAdded", []):
                            msg = added.get("message") if isinstance(added, dict) else None
                            msg_id = msg.get("id") if isinstance(msg, dict) else None
                            if isinstance(msg_id, str) and msg_id and msg_id not in seen:
                                seen.add(msg_id)
                                message_ids.append(msg_id)
                    page = data.get("nextPageToken")
                    if not page:
                        next_history_id = str(data.get("historyId") or history_id)
                        break
                    if not isinstance(page, str) or page in pages:
                        raise ProviderError(
                            "Invalid Gmail history pagination", code="gmail_invalid_page"
                        )
                    pages.add(page)
                    params["pageToken"] = page
            else:
                # Snapshot first so arrivals during the bounded initial import are replayed.
                profile = self._request_json(
                    client, "GET", "/profile", access_token=access_token, operation="get_profile"
                )
                next_history_id = str(profile.get("historyId") or "")
                if not next_history_id:
                    raise ProviderError(
                        "Missing Gmail history cursor", code="gmail_invalid_profile"
                    )
                data = self._request_json(
                    client,
                    "GET",
                    "/messages",
                    access_token=access_token,
                    operation="list_messages",
                    params={"maxResults": max_results},
                )
                for item in data.get("messages", [])[:max_results]:
                    if isinstance(item, dict) and isinstance(item.get("id"), str):
                        message_ids.append(item["id"])

            messages: list[ProviderMessage] = []
            failed_message_ids: list[str] = []
            for msg_id in message_ids:
                try:
                    messages.append(
                        self._fetch_message_with_client(
                            client,
                            access_token=access_token,
                            provider_message_id=msg_id,
                        )
                    )
                except ProviderError as exc:
                    if exc.status_code in {401, 403}:
                        raise
                    logger.warning(
                        "Failed fetching Gmail message id=%s status=%s",
                        msg_id,
                        exc.status_code,
                    )
                    failed_message_ids.append(msg_id)

        return ProviderEmailList(
            messages=messages,
            next_history_id=next_history_id,
            failed_message_ids=failed_message_ids,
        )

    def get_message(
        self,
        *,
        access_token: str,
        provider_message_id: str,
    ) -> ProviderMessage:
        """Fetch and normalize a single Gmail message."""
        with managed_http_client(self._http_client, timeout=self._timeout) as client:
            return self._fetch_message_with_client(
                client,
                access_token=access_token,
                provider_message_id=provider_message_id,
            )

    def create_draft(
        self,
        *,
        access_token: str,
        to: list[str],
        subject: str,
        body: str,
        thread_id: str | None = None,
        idempotency_key: str,
    ) -> ProviderExecutionResult:
        """Create a Gmail draft containing an idempotency metadata header."""
        raw_mime = _build_mime_base64url(
            to=to,
            subject=subject,
            body=body,
            idempotency_key=idempotency_key,
        )
        message_payload: dict[str, Any] = {"raw": raw_mime}
        if thread_id:
            message_payload["threadId"] = thread_id

        with managed_http_client(self._http_client, timeout=self._timeout) as client:
            data = self._request_json(
                client,
                "POST",
                "/drafts",
                access_token=access_token,
                operation="create_draft",
                json_body={"message": message_payload},
            )
        return ProviderExecutionResult(
            external_ref_id=str(data.get("id", "")),
            status="draft_created",
            details={"thread_id": thread_id, "idempotency_key": idempotency_key},
        )

    def send_message(
        self,
        *,
        access_token: str,
        to: list[str],
        subject: str,
        body: str,
        thread_id: str | None = None,
        idempotency_key: str,
    ) -> ProviderExecutionResult:
        """Send a Gmail message containing an X-Idempotency-Key MIME header."""
        raw_mime = _build_mime_base64url(
            to=to,
            subject=subject,
            body=body,
            idempotency_key=idempotency_key,
        )
        payload: dict[str, Any] = {"raw": raw_mime}
        if thread_id:
            payload["threadId"] = thread_id

        with managed_http_client(self._http_client, timeout=self._timeout) as client:
            data = self._request_json(
                client,
                "POST",
                "/messages/send",
                access_token=access_token,
                operation="send_message",
                json_body=payload,
            )
        return ProviderExecutionResult(
            external_ref_id=str(data.get("id", "")),
            status="sent",
            details={
                "thread_id": data.get("threadId", thread_id),
                "idempotency_key": idempotency_key,
            },
        )
