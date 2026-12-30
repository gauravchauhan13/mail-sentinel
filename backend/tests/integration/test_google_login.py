"""Exercise the deployment flow with two simulated Google identities."""

from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.redis_client import get_redis_client
from app.db.models import Email, OAuthAccount
from app.db.session import get_session_factory
from app.providers.google_oauth import READ_ONLY_SCOPES, GoogleOAuthClient
from app.providers.llm_client import MockLLMProvider
from app.providers.protocols import OAuthTokens
from app.worker.jobs import WorkerRunner
from app.worker.queue import RedisJobQueue


def test_two_workspaces(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = get_settings().model_copy(
        update={
            "mock_mode": False,
            "google_sign_in": True,
            "google_read_only": True,
            "llm_provider": "gemini",
            "gemini_api_key": "",
            "session_secret": "fake-session-secret-for-browser-test",
        }
    )
    client.app.dependency_overrides[get_settings] = lambda: settings  # type: ignore[attr-defined]

    def exchange(self, *, code, **kwargs):
        return OAuthTokens(
            access_token="token",
            google_subject=code if code != "unverified" else None,
            email_address=code + "@example.org",
            scopes=READ_ONLY_SCOPES,
        )

    monkeypatch.setattr(GoogleOAuthClient, "exchange_code", exchange)
    used = []

    def provider(s: Settings):
        used.append(s.gemini_api_key)
        return MockLLMProvider()

    monkeypatch.setattr("app.api.v1.personal_key.get_llm_provider", provider)
    monkeypatch.setattr("app.services.analyzer.get_llm_provider", provider)
    base = "/api/v1"
    auth = base + "/auth"
    key = base + "/me/gemini-key"
    assert (
        client.post(
            auth + "/login", json={"username": "admin", "password": "admin-dev-password"}
        ).status_code
        == 401
    )

    def login(who: str) -> tuple[str, dict[str, str]]:
        start = client.get(auth + "/google/sign-in", follow_redirects=False)
        params = parse_qs(urlsplit(start.headers["location"]).query)
        assert "openid" in params["scope"][0]
        url = auth + "/google/callback?code=" + who + "&state=" + params["state"][0]
        response = client.get(url, follow_redirects=False)
        assert response.status_code == 303, response.text
        assert client.get(url, follow_redirects=False).status_code >= 400
        data = client.get(auth + "/me").json()
        assert data["role"] == "google"
        accounts = client.get(base + "/accounts").json()
        assert [a["email_address"] for a in accounts] == [who + "@example.org"]
        return accounts[0]["id"], {"X-CSRF-Token": data["csrf_token"]}

    assert client.get(auth + "/method").json() == {"google": True}
    start = client.get(auth + "/google/sign-in", follow_redirects=False)
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    client.cookies.clear()
    assert (
        client.get(
            auth + "/google/callback?code=abc&state=" + state, follow_redirects=False
        ).status_code
        == 401
    )
    alice, headers = login("alice")
    secret = "alice-key-fake-123456789"
    assert client.put(key, content=secret).status_code == 403
    assert client.put(key, content=secret, headers=headers).json() == {"configured": True}
    account = db_session.get(OAuthAccount, alice)
    assert account and account.gemini_key_enc and secret not in account.gemini_key_enc
    mail = Email(
        account_id=alice,
        provider_message_id="abc",
        thread_id="t",
        body_sanitized="News",
        subject="Newsletter",
        sender="test@example.org",
        received_at=datetime.now(UTC),
    )
    db_session.add(mail)
    db_session.commit()
    path = base + "/emails/" + mail.id
    batch = base + "/accounts/" + alice + "/analyze-all"
    assert client.post(batch, headers=headers).status_code == 422
    assert client.post(batch + "?allow_external=true", headers=headers).is_success
    if not settings.use_fake_redis:
        # The external Redis fixture has no daemon. Consume the queued job here.
        worker = WorkerRunner(
            get_session_factory(settings.database_url),
            RedisJobQueue(get_redis_client(settings)),
            settings,
        )
        assert worker.run_once(timeout_seconds=1)
    assert used == [secret, secret]
    jobs = client.get(base + "/jobs").json()
    assert len(jobs) == 1 and jobs[0]["status"] == "succeeded"
    assert client.get(base + "/jobs/operations").json()["jobs"] == {"succeeded": 1}
    assert client.post(auth + "/logout", headers=headers).is_success
    assert client.get(key).status_code == 401
    bob, bheaders = login("bob")
    assert bob != alice
    assert not client.get(key).json()["configured"]
    assert client.put(key, content="bob-fake-123456789000", headers=bheaders).is_success
    assert client.get(base + "/emails").json() == []
    assert client.get(base + "/jobs").json() == []
    assert client.get(base + "/jobs/operations").json()["jobs"] == {}
    assert client.get(base + "/jobs/" + jobs[0]["id"]).status_code == 404
    assert (
        client.post(base + "/jobs/" + jobs[0]["id"] + "/replay", headers=bheaders).status_code
        == 404
    )
    assert client.get(base + "/accounts/" + bob + "/analysis").json()["total"] == 0
    assert client.get(path).status_code == 404
    assert client.post(path + "/analyze", headers=bheaders).status_code == 404
    assert client.get(base + "/accounts/" + alice + "/analysis").status_code == 404
    assert client.post(base + "/accounts/" + alice + "/sync", headers=bheaders).status_code == 404
    assert client.delete(base + "/accounts/" + alice, headers=bheaders).status_code == 404
    assert "alice" not in client.get(base + "/audit").text
    assert client.post(auth + "/logout", headers=bheaders).is_success
    current, headers = login("alice")
    assert current == alice and client.get(key).json() == {"configured": True}
    assert client.post(path + "/analyze", headers=headers).is_success
    assert used[-1] == secret
    assert client.get(base + "/accounts/" + alice + "/analysis").json()["analyzed"] == 1
    assert secret not in client.get(base + "/audit").text
    assert client.put(key, content="new-secret-1234567890", headers=headers).is_success
    assert client.post(path + "/analyze", headers=headers).is_success
    assert used[-1] == "new-secret-1234567890"
    assert client.delete(key, headers=headers).json() == {"configured": False}
    assert client.post(path + "/analyze", headers=headers).status_code == 403
