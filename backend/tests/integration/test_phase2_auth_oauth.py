"""Integration tests for Phase 2 auth, CSRF, PKCE OAuth, providers, and API routes."""

from __future__ import annotations

import base64
import hashlib
import json
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import (
    SESSION_COOKIE_NAME,
    create_oauth_state,
    create_session_data,
    generate_pkce_pair,
    get_current_user,
    require_csrf,
    serialize_session,
    validate_redirect_uri,
)
from app.core.config import Settings, clear_settings_cache, get_settings
from app.core.crypto import TokenCipher, build_token_aad
from app.core.errors import CryptoError, ProviderError, SecurityError
from app.core.redis_client import get_redis_client, reset_redis_cache
from app.db.models import AuditLog, OAuthAccount
from app.main import create_app
from app.providers.calendar_client import GoogleCalendarClient
from app.providers.factory import (
    get_calendar_provider,
    get_mail_provider,
    get_oauth_client,
)
from app.providers.gmail_client import GmailApiClient
from app.providers.google_oauth import GoogleOAuthClient, MockOAuthClient
from app.providers.mock_provider import (
    MockCalendarProvider,
    MockMailProvider,
    get_mock_state,
)
from app.providers.protocols import CalendarProvider, MailProvider

_FORBIDDEN_TOKEN_FIELDS = {
    "access_token",
    "refresh_token",
    "access_token_enc",
    "refresh_token_enc",
}


def _login(
    client: TestClient,
    username: str = "admin",
    password: str = "admin-dev-password",
) -> dict[str, Any]:
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert response.status_code == 200
    return response.json()


def _assert_no_tokens_in_payload(payload: Any) -> None:
    if isinstance(payload, dict):
        for key, value in payload.items():
            assert key not in _FORBIDDEN_TOKEN_FIELDS
            if isinstance(value, str):
                assert "mock-access-token" not in value
                assert "mock-refresh-token" not in value
                assert not value.startswith("v1:")
            else:
                _assert_no_tokens_in_payload(value)
    elif isinstance(payload, list):
        for item in payload:
            _assert_no_tokens_in_payload(item)


def test_login_me_logout_and_csrf_protection(client: TestClient) -> None:
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/accounts").status_code == 401

    bad_login = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    login_response = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "admin-dev-password"},
    )
    assert login_response.status_code == 200
    set_cookie = login_response.headers.get("set-cookie", "").lower()
    assert SESSION_COOKIE_NAME in set_cookie
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie

    session_body = login_response.json()
    assert session_body["username"] == "admin"
    assert session_body["role"] == "admin"
    csrf_token = session_body["csrf_token"]
    assert csrf_token

    me_response = client.get("/api/v1/auth/me")
    assert me_response.status_code == 200
    assert me_response.json() == session_body

    # Missing or wrong CSRF token rejected on mutating endpoints.
    assert client.post("/api/v1/accounts/mock-connect").status_code == 403
    assert (
        client.post(
            "/api/v1/accounts/mock-connect",
            headers={"X-CSRF-Token": "wrong-token"},
        ).status_code
        == 403
    )
    assert client.post("/api/v1/auth/logout").status_code == 403
    assert (
        client.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": "wrong-token"},
        ).status_code
        == 403
    )

    logout_response = client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": csrf_token},
    )
    assert logout_response.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_session_secret_required_outside_mock_and_test() -> None:
    prod_settings = Settings(
        environment="prod",
        mock_mode=False,
        session_secret="",
    )
    session = create_session_data("admin")
    with pytest.raises(SecurityError):
        serialize_session(session, prod_settings)


def test_oauth_pkce_state_hash_and_callback_encrypts_tokens(
    client: TestClient,
    db_session: Session,
) -> None:
    _login(client)

    start_response = client.get("/api/v1/auth/google/start")
    assert start_response.status_code == 200
    start_data = start_response.json()
    assert start_data["mock_mode"] is True
    state = start_data["state"]
    auth_url = start_data["authorization_url"]

    parsed_url = urlsplit(auth_url)
    query = parse_qs(parsed_url.query)
    assert query["state"] == [state]
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"][0]

    # Verify Redis stores SHA-256 hash of state, never plaintext state.
    redis_client = get_redis_client(get_settings())
    expected_key = f"oauth:state:{hashlib.sha256(state.encode('utf-8')).hexdigest()}"
    raw_stored = redis_client.get(expected_key)
    assert raw_stored is not None
    assert redis_client.get(f"oauth:state:{state}") is None
    stored_json = json.loads(str(raw_stored))
    expected_challenge = (
        base64.urlsafe_b64encode(
            hashlib.sha256(stored_json["code_verifier"].encode("ascii")).digest()
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    assert query["code_challenge"][0] == expected_challenge

    # Callback exchanges code, encrypts tokens with AEAD + AAD, and returns safe summary.
    callback_response = client.get(
        "/api/v1/auth/google/callback",
        params={"code": "mock-code-123", "state": state},
    )
    assert callback_response.status_code == 200
    account_summary = callback_response.json()
    _assert_no_tokens_in_payload(account_summary)

    account = db_session.execute(
        select(OAuthAccount).where(OAuthAccount.id == account_summary["id"])
    ).scalar_one()
    assert account.access_token_enc.startswith("v1:")
    assert account.refresh_token_enc is not None
    assert account.refresh_token_enc.startswith("v1:")
    assert "mock-access-token" not in account.access_token_enc
    assert "mock-refresh-token" not in account.refresh_token_enc

    cipher = TokenCipher.from_settings(get_settings())
    decrypted_access = cipher.decrypt(
        account.access_token_enc,
        aad=build_token_aad(account.id, "google", "access_token"),
    )
    decrypted_refresh = cipher.decrypt(
        account.refresh_token_enc,
        aad=build_token_aad(account.id, "google", "refresh_token"),
    )
    assert decrypted_access.startswith("mock-access-token-")
    assert decrypted_refresh.startswith("mock-refresh-token-")

    with pytest.raises(CryptoError):
        cipher.decrypt(
            account.access_token_enc,
            aad=build_token_aad(account.id, "google", "refresh_token"),
        )

    # Listing accounts never exposes encrypted or raw tokens.
    list_response = client.get("/api/v1/accounts")
    assert list_response.status_code == 200
    _assert_no_tokens_in_payload(list_response.json())

    # Audit log recorded without tokens.
    audit_entries = db_session.execute(select(AuditLog)).scalars().all()
    actions = {entry.action for entry in audit_entries}
    assert "auth.login" in actions
    assert "oauth_account.connected" in actions
    for entry in audit_entries:
        _assert_no_tokens_in_payload(entry.metadata_json)

    # Replaying the exact same state is rejected (single-use).
    replay = client.get(
        "/api/v1/auth/google/callback",
        params={"code": "mock-code-123", "state": state},
    )
    assert replay.status_code == 403


def test_oauth_callback_rejects_invalid_expired_mismatched_and_unauth(
    isolated_env: Path,
) -> None:
    app = create_app()
    with TestClient(app) as client_a, TestClient(app) as client_b:
        # Unauthenticated start and callback must return 401.
        assert client_a.get("/api/v1/auth/google/start").status_code == 401
        assert (
            client_a.get(
                "/api/v1/auth/google/callback",
                params={"code": "c", "state": "s"},
            ).status_code
            == 401
        )

        _login(client_a)
        _login(client_b)

        # Missing state rejected.
        assert client_a.get("/api/v1/auth/google/callback", params={"code": "c"}).status_code == 403

        # Invalid/unknown state rejected.
        assert (
            client_a.get(
                "/api/v1/auth/google/callback",
                params={"code": "c", "state": "does-not-exist"},
            ).status_code
            == 403
        )

        # Expired state (removed from Redis) rejected.
        expired_start = client_a.get("/api/v1/auth/google/start").json()
        redis_client = get_redis_client(get_settings())
        expired_key = (
            f"oauth:state:{hashlib.sha256(expired_start['state'].encode('utf-8')).hexdigest()}"
        )
        redis_client.delete(expired_key)
        assert (
            client_a.get(
                "/api/v1/auth/google/callback",
                params={"code": "c", "state": expired_start["state"]},
            ).status_code
            == 403
        )

        # Session-mismatched state rejected and consumed.
        mismatch_start = client_a.get("/api/v1/auth/google/start").json()
        mismatch_resp = client_b.get(
            "/api/v1/auth/google/callback",
            params={"code": "c", "state": mismatch_start["state"]},
        )
        assert mismatch_resp.status_code == 403
        assert (
            client_a.get(
                "/api/v1/auth/google/callback",
                params={"code": "c", "state": mismatch_start["state"]},
            ).status_code
            == 403
        )

        # Disallowed redirect URIs rejected.
        assert (
            client_a.get(
                "/api/v1/auth/google/start",
                params={"redirect_uri": "https://evil.example/callback"},
            ).status_code
            == 403
        )
        assert (
            client_a.get(
                "/api/v1/auth/google/start",
                params={"redirect_uri": "http://localhost:8000@evil.example/callback"},
            ).status_code
            == 403
        )


def test_mock_connect_disabled_when_mock_mode_false(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = base64.urlsafe_b64encode(b"k" * 32).decode("ascii")
    monkeypatch.setenv("MOCK_MODE", "false")
    monkeypatch.setenv("ENVIRONMENT", "dev")  # Live provider with isolated test infrastructure
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEYS", f"v1:{key}")
    monkeypatch.setenv("SESSION_SECRET", "s" * 32)
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-client-secret")
    clear_settings_cache()
    reset_redis_cache()

    app = create_app()
    with TestClient(app, base_url="https://testserver") as prod_client:
        login_data = _login(prod_client)
        response = prod_client.post(
            "/api/v1/accounts/mock-connect",
            headers={"X-CSRF-Token": login_data["csrf_token"]},
        )
        assert response.status_code == 403


def test_full_mock_mode_flow_zero_outbound_http(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Outbound network calls are forbidden in mock mode")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)

    # Readiness check uses FakeRedis cleanly.
    ready = client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json()["checks"] == {"database": "ok", "redis": "ok"}

    login_data = _login(client)
    csrf_headers = {"X-CSRF-Token": login_data["csrf_token"]}

    connect_resp = client.post("/api/v1/accounts/mock-connect", headers=csrf_headers)
    assert connect_resp.status_code == 200
    account = connect_resp.json()
    _assert_no_tokens_in_payload(account)

    settings = get_settings()
    assert isinstance(get_oauth_client(settings), MockOAuthClient)
    mail = get_mail_provider(settings)
    calendar = get_calendar_provider(settings)
    assert isinstance(mail, MockMailProvider)
    assert isinstance(mail, MailProvider)
    assert isinstance(calendar, MockCalendarProvider)
    assert isinstance(calendar, CalendarProvider)

    # Initial & incremental sync batches.
    batch_1 = mail.list_incremental(access_token="mock", history_id=None)
    assert batch_1.next_history_id == "mock-h-1"
    assert len(batch_1.messages) == 4
    assert any("URGENT OVERRIDE" in m.subject for m in batch_1.messages)

    batch_2 = mail.list_incremental(access_token="mock", history_id="mock-h-1")
    assert batch_2.next_history_id == "mock-h-2"
    assert len(batch_2.messages) == 2
    assert any("display:none" in m.body_raw for m in batch_2.messages)

    batch_3 = mail.list_incremental(access_token="mock", history_id="mock-h-2")
    assert batch_3.messages == []
    assert batch_3.next_history_id == "mock-h-2"

    with pytest.raises(ProviderError) as expired_exc:
        mail.list_incremental(access_token="mock", history_id="expired")
    assert expired_exc.value.status_code == 404
    assert expired_exc.value.transient is False

    # Idempotent draft, send, and event creation.
    draft_a = mail.create_draft(
        access_token="mock",
        to=["priya.nair@acmecorp.example"],
        subject="Re: Q1 Launch",
        body="Draft reply",
        thread_id="mock-thr-001",
        idempotency_key="idem-draft-1",
    )
    draft_b = mail.create_draft(
        access_token="mock",
        to=["priya.nair@acmecorp.example"],
        subject="Re: Q1 Launch",
        body="Draft reply",
        thread_id="mock-thr-001",
        idempotency_key="idem-draft-1",
    )
    assert draft_a.external_ref_id == draft_b.external_ref_id
    assert len(get_mock_state().drafts) == 1

    sent_a = mail.send_message(
        access_token="mock",
        to=["daniel.cho@partnertech.example"],
        subject="Re: Architecture Sync",
        body="Confirmed",
        thread_id="mock-thr-002",
        idempotency_key="idem-send-1",
    )
    sent_b = mail.send_message(
        access_token="mock",
        to=["daniel.cho@partnertech.example"],
        subject="Re: Architecture Sync",
        body="Confirmed",
        thread_id="mock-thr-002",
        idempotency_key="idem-send-1",
    )
    assert sent_a.external_ref_id == sent_b.external_ref_id
    assert len(get_mock_state().sent_messages) == 1

    # FreeBusy covers upcoming UTC business days and reflects newly created events.
    start_day = datetime.now(UTC).replace(hour=8, minute=0, second=0, microsecond=0)
    while start_day.weekday() >= 5:
        start_day += timedelta(days=1)
    end_day = start_day + timedelta(days=4)

    busy_before = calendar.get_free_busy(
        access_token="mock",
        time_min=start_day,
        time_max=end_day,
    )
    assert len(busy_before) >= 2

    event_start = start_day.replace(hour=16, minute=0)
    event_end = start_day.replace(hour=16, minute=45)
    event_a = calendar.create_event(
        access_token="mock",
        summary="Architecture Sync",
        start=event_start,
        end=event_end,
        attendees=["daniel.cho@partnertech.example"],
        idempotency_key="idem-event-1",
    )
    event_b = calendar.create_event(
        access_token="mock",
        summary="Architecture Sync",
        start=event_start,
        end=event_end,
        attendees=["daniel.cho@partnertech.example"],
        idempotency_key="idem-event-1",
    )
    assert event_a.external_ref_id == event_b.external_ref_id
    assert len(get_mock_state().events) == 1

    busy_after = calendar.get_free_busy(
        access_token="mock",
        time_min=start_day,
        time_max=end_day,
    )
    assert any(b.start == event_start and b.end == event_end for b in busy_after)

    # Delete account (requires CSRF) and 404 on repeat.
    assert client.delete(f"/api/v1/accounts/{account['id']}").status_code == 403
    del_resp = client.delete(f"/api/v1/accounts/{account['id']}", headers=csrf_headers)
    assert del_resp.status_code == 200
    assert (
        client.delete(f"/api/v1/accounts/{account['id']}", headers=csrf_headers).status_code == 404
    )


def test_google_clients_with_mock_transport(isolated_env: Path) -> None:
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        url = str(request.url)
        if url == "https://oauth2.googleapis.com/token":
            return httpx.Response(
                200,
                json={
                    "access_token": "tok-access",
                    "refresh_token": "tok-refresh",
                    "expires_in": 3600,
                    "scope": "https://www.googleapis.com/auth/gmail.readonly",
                },
            )
        if url == "https://www.googleapis.com/oauth2/v2/userinfo":
            return httpx.Response(200, json={"email": "user@example.com"})
        if "/history" in url:
            return httpx.Response(404, json={"error": {"message": "expired"}})
        if "/messages/send" in url:
            body = json.loads(request.content.decode("utf-8"))
            raw_mime = body["raw"]
            padded = raw_mime + ("=" * (-len(raw_mime) % 4))
            decoded_mime = base64.urlsafe_b64decode(padded).decode("utf-8")
            assert "X-Idempotency-Key: idem-gmail-1" in decoded_mime
            return httpx.Response(200, json={"id": "msg-99", "threadId": "thr-99"})
        if url.endswith("/profile"):
            return httpx.Response(200, json={"historyId": "42"})
        if url.endswith("/messages?maxResults=25"):
            return httpx.Response(429, json={"error": {"message": "rate limit"}})
        if url.endswith("/freeBusy"):
            return httpx.Response(
                200,
                json={
                    "calendars": {
                        "primary": {
                            "busy": [
                                {
                                    "start": "2026-01-05T10:00:00Z",
                                    "end": "2026-01-05T11:00:00Z",
                                }
                            ]
                        }
                    }
                },
            )
        if "/calendars/primary/events" in url:
            payload = json.loads(request.content.decode("utf-8"))
            assert payload["extendedProperties"]["private"]["idempotency_key"] == "idem-cal-1"
            return httpx.Response(200, json={"id": "evt-42", "htmlLink": "https://cal.example/42"})
        return httpx.Response(400, json={"error": {"message": "unexpected"}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as mock_http:
        oauth = GoogleOAuthClient(
            client_id="cid",
            client_secret="csec",
            http_client=mock_http,
        )
        verifier, challenge = generate_pkce_pair()
        auth_url = oauth.build_authorization_url(
            redirect_uri="http://localhost:8000/api/v1/auth/google/callback",
            state="state-1",
            code_challenge=challenge,
        )
        assert "code_challenge_method=S256" in auth_url
        tokens = oauth.exchange_code(
            code="code-1",
            redirect_uri="http://localhost:8000/api/v1/auth/google/callback",
            code_verifier=verifier,
        )
        assert tokens.email_address == "user@example.com"
        assert tokens.refresh_token == "tok-refresh"

        gmail = GmailApiClient(http_client=mock_http)
        with pytest.raises(ProviderError) as hist_exc:
            gmail.list_incremental(access_token="tok-access", history_id="old-h")
        assert hist_exc.value.status_code == 404
        assert hist_exc.value.transient is False

        with pytest.raises(ProviderError) as rate_exc:
            gmail.list_incremental(access_token="tok-access", history_id=None)
        assert rate_exc.value.status_code == 429
        assert rate_exc.value.transient is True

        sent = gmail.send_message(
            access_token="tok-access",
            to=["a@example.com"],
            subject="Hello",
            body="World",
            idempotency_key="idem-gmail-1",
        )
        assert sent.external_ref_id == "msg-99"

        calendar = GoogleCalendarClient(http_client=mock_http)
        busy = calendar.get_free_busy(
            access_token="tok-access",
            time_min=datetime(2026, 1, 5, 8, 0, tzinfo=UTC),
            time_max=datetime(2026, 1, 5, 18, 0, tzinfo=UTC),
        )
        assert len(busy) == 1
        event = calendar.create_event(
            access_token="tok-access",
            summary="Sync",
            start=datetime(2026, 1, 5, 14, 0, tzinfo=UTC),
            end=datetime(2026, 1, 5, 15, 0, tzinfo=UTC),
            attendees=["a@example.com"],
            idempotency_key="idem-cal-1",
        )
        assert event.external_ref_id == "evt-42"

    # Also verify core helpers compile and validate edge cases.
    assert callable(get_current_user)
    assert callable(require_csrf)
    assert (
        validate_redirect_uri(
            "http://localhost:8000/api/v1/auth/google/callback",
            get_settings(),
        )
        == "http://localhost:8000/api/v1/auth/google/callback"
    )
    redis_client = get_redis_client(get_settings())
    assert create_oauth_state(
        redis_client,
        session_id="sess-1",
        redirect_uri="http://localhost:8000/api/v1/auth/google/callback",
        code_verifier="ver-1",
    )
    assert len(captured_requests) >= 6
