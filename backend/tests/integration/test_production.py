"""Offline checks for production configuration, provider boundaries and recovery."""

from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.auth import SESSION_COOKIE_NAME
from app.core.config import Settings, get_settings
from app.core.crypto import TokenCipher, build_token_aad
from app.core.errors import CryptoError, ProviderError, SecurityError
from app.core.redis_client import get_redis_client
from app.db.models import Job, OAuthAccount
from app.db.session import get_session_factory
from app.providers.gmail_client import GmailApiClient
from app.providers.google_oauth import GoogleOAuthClient
from app.providers.protocols import OAuthTokens
from app.services.approvals import approve_item, create_approval_item
from app.services.executor import execute_approval_item
from app.services.tokens import access_token_for
from app.worker.jobs import WorkerRunner
from app.worker.queue import RedisJobQueue
from tests.integration.test_phase5_approvals_evals import (
    _login_and_connect_mock,
    _send_email_payload,
)


def production() -> Settings:
    return Settings(
        environment="prod",
        mock_mode=False,
        use_fake_redis=False,
        database_url="postgresql+psycopg://user:dummy@postgres/mail",
        admin_password="synthetic-password-1234",
        session_secret="s" * 32,
        token_encryption_keys="v1:" + "A" * 43 + "=",
        token_active_key_version="v1",
        google_client_id="dummy",
        google_client_secret="dummy",
        google_redirect_uri="https://mail.example/api/v1/auth/google/callback",
        allowed_redirect_origins=["https://mail.example"],
        frontend_url="https://mail.example",
        enable_mail_writes=False,
        enable_calendar_writes=False,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("mock_mode", True),
        ("use_fake_redis", True),
        ("database_url", "sqlite:///x"),
        ("admin_password", "admin-dev-password"),
        ("admin_password", ""),
        ("session_secret", "short"),
        ("token_encryption_keys", "bad"),
        ("token_active_key_version", "v2"),
        ("allowed_redirect_origins", ["*"]),
        ("google_redirect_uri", "http://mail.example/api/v1/auth/google/callback"),
        ("frontend_url", "https://other.example"),
        ("redis_url", "file:///tmp/example"),
    ],
)
def test_production_startup(field: str, value: object) -> None:
    settings = production()
    settings.validate_startup_secrets()
    assert not settings.analysis_enabled
    assert not settings.writes_allowed("send_email")
    assert not settings.writes_allowed("create_calendar_event")
    with pytest.raises((ValueError, CryptoError)):
        settings.model_copy(update={field: value}).validate_startup_secrets()


def test_logout_invalidates_cookie_and_limits_login(client: TestClient) -> None:
    headers, _ = _login_and_connect_mock(client)
    token = client.cookies[SESSION_COOKIE_NAME]
    assert client.post("/api/v1/auth/logout", headers=headers).is_success
    client.cookies.set(SESSION_COOKIE_NAME, token)
    assert client.get("/api/v1/auth/me").status_code == 401
    for attempt in range(11):
        result = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "incorrect"}
        )
        assert result.status_code == (401 if attempt < 10 else 429)


def test_refresh_once_and_revocation(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, aid = _login_and_connect_mock(client)
    account = db_session.get(OAuthAccount, aid)
    assert account and account.refresh_token_enc
    settings = get_settings()
    cipher = TokenCipher.from_settings(settings)
    aad = build_token_aad(aid, account.provider, "refresh_token")
    original = cipher.decrypt(account.refresh_token_enc, aad=aad)
    account.expires_at = datetime.now(UTC)
    db_session.commit()
    oauth = Mock()
    oauth.refresh_access_token.return_value = OAuthTokens(
        access_token="renewed",
        email_address=account.email_address,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    monkeypatch.setattr("app.services.tokens.get_oauth_client", lambda _: oauth)
    with get_session_factory()() as other:
        stale = other.get(OAuthAccount, aid)
        assert stale
        assert access_token_for(db_session, account, settings) == "renewed"
        assert access_token_for(other, stale, settings) == "renewed"
    oauth.refresh_access_token.assert_called_once()
    assert (
        account.refresh_token_enc and cipher.decrypt(account.refresh_token_enc, aad=aad) == original
    )
    assert "renewed" not in account.access_token_enc
    account.expires_at = datetime.now(UTC)
    db_session.commit()
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda _: httpx.Response(400, json={"error": "invalid_grant"})
        )
    ) as http:
        google = GoogleOAuthClient(client_id="test", client_secret="test", http_client=http)
        monkeypatch.setattr("app.services.tokens.get_oauth_client", lambda _: google)
        with pytest.raises(ProviderError, match="Reconnect"):
            access_token_for(db_session, account, settings)
    assert account.sync_status == "reconnect_required"


def test_history_pages_and_draft() -> None:
    fetched = []

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["Authorization"] == "Bearer synthetic"
        if req.url.path.endswith("/history"):
            first = "pageToken" not in req.url.params
            ids = ["a"] if first else ["a", "b"]
            return httpx.Response(
                200,
                json={
                    "historyId": "55",
                    "nextPageToken": "page2" if first else None,
                    "history": [{"messagesAdded": [{"message": {"id": i}} for i in ids]}],
                },
            )
        if req.url.path.endswith("/drafts"):
            return httpx.Response(200, json={"id": "draft"})
        mid = req.url.path.rsplit("/", 1)[1]
        fetched.append(mid)
        return httpx.Response(
            200,
            json={
                "id": mid,
                "threadId": "thread",
                "internalDate": "1000",
                "payload": {
                    "mimeType": "multipart/alternative",
                    "parts": [{"mimeType": "text/plain", "body": {"data": "SGVsbG8="}}],
                },
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        gmail = GmailApiClient(http_client=http)
        batch = gmail.list_incremental(access_token="synthetic", history_id="1", max_results=1)
        assert fetched == ["a", "b"] and batch.next_history_id == "55"
        assert [m.body_raw for m in batch.messages] == ["Hello", "Hello"]
        assert (
            gmail.create_draft(
                access_token="synthetic", idempotency_key="key", **_send_email_payload()
            ).external_ref_id
            == "draft"
        )


def test_recover_missing_queue_entry(db_session: Session) -> None:
    old = datetime.now(UTC) - timedelta(minutes=5)
    job = Job(job_type="probe", idempotency_key="probe", updated_at=old)
    db_session.add(job)
    db_session.commit()
    worker = WorkerRunner(get_session_factory(), RedisJobQueue(get_redis_client()), get_settings())
    worker.register_handler("probe", lambda db, j: {})
    worker.recover_jobs()
    worker.recover_jobs()
    db_session.refresh(job)
    assert job.status == "succeeded" and job.attempts == 1


def test_pause_and_interrupted_send(client: TestClient, db_session: Session) -> None:
    _, aid = _login_and_connect_mock(client)
    item = create_approval_item(
        db_session,
        account_id=aid,
        source_email_id=None,
        action_type="send_email",
        payload=_send_email_payload(),
        idempotency_key="send",
        actor_type="user",
        actor_id="admin",
    )
    approve_item(db_session, approval_id=item.id, decided_by="admin", reason=None)
    with pytest.raises(SecurityError, match="paused"):
        execute_approval_item(
            db_session,
            approval_id=item.id,
            settings=get_settings().model_copy(update={"pause_mail_writes": True}),
        )
    db_session.refresh(item)
    assert item.claim_token is None and item.status == "approved"
    item.claim_token = "interrupted"
    job = Job(
        job_type="execute_approval",
        idempotency_key="once",
        status="running",
        payload_json={"approval_id": item.id},
    )
    db_session.add(job)
    db_session.commit()
    worker = WorkerRunner(get_session_factory(), RedisJobQueue(get_redis_client()), get_settings())
    worker._recover_interrupted(db_session, job)
    db_session.commit()
    assert item.delivery_uncertain and job.status == "dead_letter"
    with pytest.raises(SecurityError):
        execute_approval_item(db_session, approval_id=item.id, settings=get_settings())
