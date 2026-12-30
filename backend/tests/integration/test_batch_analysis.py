"""Account-wide analysis and Gemini transport tests. No live provider traffic."""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import Email, EmailClassification, Job
from app.providers.llm_client import get_llm_provider
from app.providers.protocols import EmailAnalysisInput
from tests.integration.test_phase3_worker_ingestion import _login_and_connect_mock


def test_analyze_all_skips_complete_and_handles_older_mail(
    client: TestClient, db_session: Session
) -> None:
    headers, aid = _login_and_connect_mock(client)
    base = f"/api/v1/accounts/{aid}"
    settings = get_settings().model_copy(update={"use_fake_redis": True})
    client.app.dependency_overrides[get_settings] = lambda: settings  # type: ignore[attr-defined]
    result = client.post(base + "/sync?execute_now=true", headers=headers)
    assert result.status_code == 200
    first = db_session.scalars(select(Email)).first()
    assert first
    assert client.post(f"/api/v1/emails/{first.id}/analyze", headers=headers).is_success
    prior = db_session.scalar(
        select(EmailClassification.id).where(EmailClassification.email_id == first.id)
    )
    for i in range(48):
        db_session.add(
            Email(
                account_id=aid,
                provider_message_id=f"old-{i}",
                thread_id="t",
                sender="tester@example.org",
                subject="Weekly digest",
                body_sanitized="Newsletter",
                received_at=datetime.now(UTC),
            )
        )
    db_session.commit()
    assert client.post(base + "/analyze-all").status_code == 403
    assert client.get(base + "/analysis").json()["total"] == 52
    assert client.post(base + "/analyze-all", headers=headers).status_code == 202
    stats = client.get(base + "/analysis").json()
    assert stats["total"] == stats["analyzed"] == 52
    assert stats["pending"] == stats["failed"] == 0
    assert client.post(base + "/analyze-all", headers=headers).json()["pending"] == 0
    db_session.expire_all()
    assert (
        db_session.scalar(
            select(EmailClassification.id).where(EmailClassification.email_id == first.id)
        )
        == prior
    )
    assert max(db_session.scalars(select(Job.attempts))) == 1


def test_read_only_sync_auto_analyzes_and_retries(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers, aid = _login_and_connect_mock(client)
    base = f"/api/v1/accounts/{aid}"
    settings = get_settings().model_copy(update={"google_read_only": True, "use_fake_redis": True})
    client.app.dependency_overrides[get_settings] = lambda: settings  # type: ignore[attr-defined]
    real = get_llm_provider(settings)
    stub = Mock()
    calls = 0

    def classify(data: EmailAnalysisInput):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("fixture failure")
        return real.analyze_email(data)

    stub.analyze_email.side_effect = classify
    monkeypatch.setattr("app.services.analyzer.get_llm_provider", lambda _: stub)
    assert client.post(base + "/sync?execute_now=true", headers=headers).is_success
    stats = client.get(base + "/analysis").json()
    assert stats["failed"] == 1 and stats["analyzed"] == 3
    assert client.post(base + "/analyze-all?retry_failed=true", headers=headers).is_success
    assert client.get(base + "/analysis").json()["analyzed"] == 4
    assert calls == 5
    messages = client.get("/api/v1/emails").json()
    meeting = next(m for m in messages if "Coffee" in m["subject"])
    body = meeting["classification"]["proposed_reply_body"]
    assert body
    alerts = [m for m in messages if m["classification"]["prompt_injection_suspected"]]
    assert alerts and all(not m["classification"]["proposed_reply_body"] for m in alerts)
    draft = client.post(
        "/api/v1/approvals",
        headers=headers,
        json={
            "action_type": "draft_email",
            "source_email_id": meeting["id"],
            "account_id": aid,
            "payload": {
                "to": ["daniel.cho@partnertech.example"],
                "subject": "Re: Coffee",
                "body": body,
            },
            "idempotency_key": "draft:test-read-only",
        },
    )
    assert draft.status_code == 201, draft.text
    path = "/api/v1/approvals/" + draft.json()["id"]
    assert client.post(path + "/approve", headers=headers).is_success
    assert client.post(path + "/execute", headers=headers).status_code == 403
    assert client.post(base + "/sync?execute_now=true", headers=headers).is_success
    assert client.get(base + "/analysis").json()["analyzed"] == 6
    assert calls == 7


def test_gemini_rejection_recovery(
    client: TestClient, db_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.errors import ProviderError

    headers, aid = _login_and_connect_mock(client)
    base = f"/api/v1/accounts/{aid}"
    settings = get_settings().model_copy(
        update={"google_read_only": True, "use_fake_redis": True, "llm_provider": "gemini"}
    )
    client.app.dependency_overrides[get_settings] = lambda: settings  # type: ignore[attr-defined]
    stub = Mock()
    stub.analyze_email.side_effect = ProviderError("Gemini HTTP 400. Bad request", transient=False)
    monkeypatch.setattr("app.services.analyzer.get_llm_provider", lambda _: stub)
    assert client.post(base + "/sync?execute_now=true", headers=headers).is_success
    assert stub.analyze_email.call_count == 1
    jobs = db_session.scalars(select(Job).where(Job.job_type == "analyze_email")).all()
    for job in jobs:
        job.updated_at = datetime.now(UTC) - timedelta(minutes=3)
    db_session.commit()
    state = client.get(base + "/analysis").json()
    assert state["stalled"] and state["provider_status"] == 400
    assert state["pending"] == 3 and state["failed"] == 1
    stub.analyze_email.side_effect = get_llm_provider(settings).analyze_email
    failed = next(j for j in jobs if j.status == "dead_letter")
    assert client.post(f"/api/v1/jobs/{failed.id}/replay", headers=headers).is_success
    assert client.get(base + "/analysis").json()["analyzed"] == 1
    assert client.post(base + "/analyze-all?retry_failed=true", headers=headers).is_success
    assert client.get(base + "/analysis").json()["analyzed"] == 4


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("generate_content_free_tier_requests, limit: 0", "unavailable"),
        ("GenerateRequestsPerDay", "daily"),
        ("TokensPerMinute", "minute"),
        ("GenerateRequestsPerMinutePerProjectPerModel-FreeTier", "minute"),
        ("generate_content_free_tier_requests_per_day", "daily"),
        ("RESOURCE_EXHAUSTED", "unknown"),
    ],
)
def test_gemini_quota(reason: str, expected: str) -> None:
    from app.providers.llm_client import gemini_failure, gemini_quota

    response = httpx.Response(429, json={"error": {"message": reason + " private_value"}})
    assert gemini_quota(response) == expected
    assert "private_value" not in gemini_failure(response)


def test_flash_lite_pacing(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.providers import llm_client

    clock = [0.0]

    def advance(delay: float) -> None:
        clock[0] += delay

    monkeypatch.setattr(llm_client, "monotonic", lambda: clock[0])
    monkeypatch.setattr(llm_client, "sleep", advance)
    pacer = llm_client.GeminiPacer()
    for i in range(25):
        pacer.wait()
        assert clock[0] == i * 5
        advance(0.75)


def test_preflight_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    from live_test import check_gemini

    def reject(*args, **kwargs):
        return httpx.Response(400, json={"error": {"message": "API key not valid: private_value"}})

    monkeypatch.setattr(httpx.Client, "post", reject)
    with pytest.raises(SystemExit, match="Gemini HTTP 400") as error:
        check_gemini("fixture-key")
    assert "private_value" not in str(error.value)


def test_gemini_flash_lite_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings(
        mock_mode=False,
        llm_provider="gemini",
        gemini_api_key="fixture-key",
        llm_base_url="https://example.invalid",
    )

    def post(self: httpx.Client, url: str, **kwargs):
        assert (
            url
            == "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite:generateContent"
        )
        assert kwargs["headers"] == {"x-goog-api-key": "fixture-key"}
        assert kwargs["json"]["generationConfig"]["responseMimeType"] == "application/json"
        assert kwargs["json"]["contents"][0]["parts"][0]["text"] == "fixture"
        assert "temperature" not in kwargs["json"]
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "category": "fyi",
                                            "priority": "low",
                                            "requires_reply": False,
                                            "meeting_intent": False,
                                            "confidence": 0.9,
                                            "rationale": "News",
                                            "model_version": "untrusted",
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    result = get_llm_provider(settings).analyze_email(
        EmailAnalysisInput(
            email_id="test",
            sender="person@example.org",
            recipients=[],
            subject="News",
            sanitized_body="Hello",
            isolated_prompt_block="fixture",
            received_at=datetime.now(UTC),
        )
    )
    assert result.model_version == "gemini-3.1-flash-lite"
