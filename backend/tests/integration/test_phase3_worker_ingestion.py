"""Integration tests for Phase 3 incremental ingestion, worker runner, retries, and DLQ."""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import ProviderError
from app.core.redis_client import get_redis_client
from app.db.models import AuditLog, Email, Job, OAuthAccount
from app.db.session import get_session_factory
from app.providers.mock_provider import MockMailProvider
from app.providers.protocols import ProviderEmailList, ProviderExecutionResult, ProviderMessage
from app.services import ingestion
from app.services.ingestion import basic_sanitize_text, create_or_get_job, enqueue_sync_job
from app.worker.jobs import WorkerRunner
from app.worker.queue import RedisJobQueue


def _login_and_connect_mock(client: TestClient) -> tuple[dict[str, str], str]:
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "admin-dev-password"},
    )
    assert login_resp.status_code == 200
    csrf_headers = {"X-CSRF-Token": login_resp.json()["csrf_token"]}

    connect_resp = client.post("/api/v1/accounts/mock-connect", headers=csrf_headers)
    assert connect_resp.status_code == 200
    account_id = connect_resp.json()["id"]
    return csrf_headers, account_id


class _TransientThenRecoverProvider:
    """Fake MailProvider failing transiently N times before delegating to MockMailProvider."""

    def __init__(self, fail_times: int, error_message: str) -> None:
        self._delegate = MockMailProvider()
        self.fail_times = fail_times
        self.error_message = error_message
        self.calls = 0

    def list_incremental(
        self,
        *,
        access_token: str,
        history_id: str | None,
        max_results: int = 25,
    ) -> ProviderEmailList:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise ProviderError(
                self.error_message,
                code="provider_unavailable",
                status_code=503,
                transient=True,
            )
        return self._delegate.list_incremental(
            access_token=access_token,
            history_id=history_id,
            max_results=max_results,
        )

    def get_message(
        self,
        *,
        access_token: str,
        provider_message_id: str,
    ) -> ProviderMessage:
        return self._delegate.get_message(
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
        return self._delegate.create_draft(
            access_token=access_token,
            to=to,
            subject=subject,
            body=body,
            thread_id=thread_id,
            idempotency_key=idempotency_key,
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
        return self._delegate.send_message(
            access_token=access_token,
            to=to,
            subject=subject,
            body=body,
            thread_id=thread_id,
            idempotency_key=idempotency_key,
        )


class _AlwaysFailProvider(_TransientThenRecoverProvider):
    """Fake MailProvider supporting toggled failure mode (transient or non-transient)."""

    def __init__(self, error_message: str, *, transient: bool = True) -> None:
        super().__init__(fail_times=0, error_message=error_message)
        self.should_fail = True
        self.transient = transient

    def list_incremental(
        self,
        *,
        access_token: str,
        history_id: str | None,
        max_results: int = 25,
    ) -> ProviderEmailList:
        self.calls += 1
        if self.should_fail:
            raise ProviderError(
                self.error_message,
                code="provider_error",
                status_code=503 if self.transient else 400,
                transient=self.transient,
            )
        return self._delegate.list_incremental(
            access_token=access_token,
            history_id=history_id,
            max_results=max_results,
        )


class _PartialFailureProvider:
    """Fake MailProvider reporting one failed message ID until recovered."""

    def __init__(self, failed_id: str) -> None:
        self._delegate = MockMailProvider()
        self.failed_id = failed_id
        self.recovered = False

    def list_incremental(
        self,
        *,
        access_token: str,
        history_id: str | None,
        max_results: int = 25,
    ) -> ProviderEmailList:
        batch = self._delegate.list_incremental(
            access_token=access_token,
            history_id=history_id,
            max_results=max_results,
        )
        if not self.recovered and history_id is None:
            remaining = [m for m in batch.messages if m.provider_message_id != self.failed_id]
            return ProviderEmailList(
                messages=remaining,
                next_history_id=batch.next_history_id,
                failed_message_ids=[self.failed_id],
            )
        return batch

    def get_message(
        self,
        *,
        access_token: str,
        provider_message_id: str,
    ) -> ProviderMessage:
        if provider_message_id == self.failed_id and not self.recovered:
            raise ProviderError(
                "Temporary error fetching message",
                code="message_fetch_failed",
                status_code=503,
                transient=True,
            )
        return self._delegate.get_message(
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
        return self._delegate.create_draft(
            access_token=access_token,
            to=to,
            subject=subject,
            body=body,
            thread_id=thread_id,
            idempotency_key=idempotency_key,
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
        return self._delegate.send_message(
            access_token=access_token,
            to=to,
            subject=subject,
            body=body,
            thread_id=thread_id,
            idempotency_key=idempotency_key,
        )


def test_basic_sanitize_text_normalizes_and_truncates() -> None:
    raw = "Hello\x00   world\r\n\r\n\r\n  line\t\ttwo   \n\n\n\nend"
    assert basic_sanitize_text(raw) == "Hello world\n\nline two\n\nend"
    assert basic_sanitize_text("abcdef", max_len=3) == "abc"
    assert basic_sanitize_text("abcdef", max_len=0) == ""


def test_incremental_sync_and_idempotency(
    client: TestClient,
    db_session: Session,
) -> None:
    # Unauthenticated access rejected on new read/write endpoints.
    assert client.get("/api/v1/emails").status_code == 401
    assert client.get("/api/v1/jobs").status_code == 401
    assert client.post("/api/v1/accounts/missing/sync").status_code == 401

    csrf_headers, account_id = _login_and_connect_mock(client)

    # Missing CSRF rejected on sync endpoint.
    assert client.post(f"/api/v1/accounts/{account_id}/sync").status_code == 403

    # Sync 1 (execute_now via query param): mock-h-1 ingests 4 emails + 4 unique analyze_email jobs.
    sync1 = client.post(
        f"/api/v1/accounts/{account_id}/sync?execute_now=true",
        headers=csrf_headers,
    )
    assert sync1.status_code == 200
    body1 = sync1.json()
    assert body1["status"] == "succeeded"
    assert body1["summary"]["ingested_count"] == 4
    assert body1["summary"]["skipped_duplicates"] == 0
    assert body1["summary"]["queued_analysis_jobs"] == 4
    assert body1["summary"]["history_id"] == "mock-h-1"
    assert body1["summary"]["sync_status"] == "ok"

    # Drain the 4 analyze_email stub jobs so the queue is clean.
    settings = get_settings()
    queue = RedisJobQueue(get_redis_client(settings))
    runner = WorkerRunner(get_session_factory(), queue, settings)
    drained = 0
    while runner.run_once(timeout_seconds=0):
        drained += 1
    assert drained == 4

    emails_after_1 = db_session.execute(select(Email)).scalars().all()
    analyze_after_1 = (
        db_session.execute(select(Job).where(Job.job_type == "analyze_email")).scalars().all()
    )
    assert len(emails_after_1) == 4
    assert len(analyze_after_1) == 4
    assert all(j.status == "succeeded" for j in analyze_after_1)

    # Verify active sync job reuse and idempotent create_or_get_job.
    job_a, created_a = create_or_get_job(
        db_session,
        job_type="analyze_email",
        account_id=account_id,
        payload={"email_id": emails_after_1[0].id},
        idempotency_key=f"analyze:{emails_after_1[0].id}",
    )
    assert created_a is False
    assert job_a.id in {j.id for j in analyze_after_1}

    queued_sync_1 = enqueue_sync_job(db_session, queue, account_id=account_id, actor_id="admin")
    queued_sync_2 = enqueue_sync_job(db_session, queue, account_id=account_id, actor_id="admin")
    assert queued_sync_1.id == queued_sync_2.id

    # Execute queued sync 2 -> advances mock-h-1 -> mock-h-2 with +2 emails.
    assert runner.run_once(timeout_seconds=0) is True
    db_session.expire_all()
    assert runner.last_summary is not None
    assert runner.last_summary["ingested_count"] == 2
    assert runner.last_summary["queued_analysis_jobs"] == 2
    assert runner.last_summary["history_id"] == "mock-h-2"

    emails_after_2 = db_session.execute(select(Email)).scalars().all()
    analyze_after_2 = (
        db_session.execute(select(Job).where(Job.job_type == "analyze_email")).scalars().all()
    )
    assert len(emails_after_2) == 6
    assert len(analyze_after_2) == 6

    # Drain new analyze_email jobs.
    while runner.run_once(timeout_seconds=0):
        pass

    # Sync 3 on mock-h-2 via JSON body inserts 0 duplicate emails and 0 duplicate analyze jobs.
    sync3 = client.post(
        f"/api/v1/accounts/{account_id}/sync",
        headers=csrf_headers,
        json={"force_full": False, "execute_now": True},
    )
    assert sync3.status_code == 200
    body3 = sync3.json()
    assert body3["status"] == "succeeded"
    assert body3["summary"]["ingested_count"] == 0
    assert body3["summary"]["skipped_duplicates"] == 0
    assert body3["summary"]["queued_analysis_jobs"] == 0
    assert body3["summary"]["history_id"] == "mock-h-2"

    db_session.expire_all()
    assert len(db_session.execute(select(Email)).scalars().all()) == 6
    assert (
        len(db_session.execute(select(Job).where(Job.job_type == "analyze_email")).scalars().all())
        == 6
    )

    # Verify emails and jobs API endpoints.
    emails_resp = client.get(f"/api/v1/emails?account_id={account_id}&limit=4&offset=0")
    assert emails_resp.status_code == 200
    listed_emails = emails_resp.json()
    assert len(listed_emails) == 4

    email_detail = client.get(f"/api/v1/emails/{listed_emails[0]['id']}")
    assert email_detail.status_code == 200
    assert email_detail.json()["id"] == listed_emails[0]["id"]
    assert client.get("/api/v1/emails/nonexistent-id").status_code == 404

    jobs_resp = client.get(f"/api/v1/jobs?job_type=sync_account&account_id={account_id}")
    assert jobs_resp.status_code == 200
    assert len(jobs_resp.json()) == 3
    job_detail = client.get(f"/api/v1/jobs/{body1['job_id']}")
    assert job_detail.status_code == 200
    assert job_detail.json()["status"] == "succeeded"
    assert client.get("/api/v1/jobs/nonexistent-id").status_code == 404


def test_expired_history_id_triggers_bounded_resync_and_dedup(
    client: TestClient,
    db_session: Session,
) -> None:
    csrf_headers, account_id = _login_and_connect_mock(client)

    first = client.post(
        f"/api/v1/accounts/{account_id}/sync",
        headers=csrf_headers,
        json={"execute_now": True},
    )
    assert first.status_code == 200
    assert first.json()["summary"]["ingested_count"] == 4

    # Simulate an expired provider history cursor.
    account = db_session.get(OAuthAccount, account_id)
    assert account is not None
    account.history_id = "expired"
    db_session.commit()

    resync = client.post(
        f"/api/v1/accounts/{account_id}/sync",
        headers=csrf_headers,
        json={"execute_now": True},
    )
    assert resync.status_code == 200
    body = resync.json()
    assert body["status"] == "succeeded"
    assert body["summary"]["ingested_count"] == 0
    assert body["summary"]["skipped_duplicates"] == 4
    assert body["summary"]["queued_analysis_jobs"] == 0
    assert body["summary"]["history_id"] == "mock-h-1"
    assert body["summary"]["sync_status"] == "ok"

    db_session.expire_all()
    assert len(db_session.execute(select(Email)).scalars().all()) == 4
    assert (
        len(db_session.execute(select(Job).where(Job.job_type == "analyze_email")).scalars().all())
        == 4
    )
    audit_events = (
        db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "sync_cursor_expired_resync",
                AuditLog.resource_id == account_id,
            )
        )
        .scalars()
        .all()
    )
    assert len(audit_events) == 1


def test_transient_failure_backoff_retry_and_recovery(
    client: TestClient,
    db_session: Session,
) -> None:
    _csrf_headers, account_id = _login_and_connect_mock(client)
    settings = get_settings()
    queue = RedisJobQueue(get_redis_client(settings))
    provider = _TransientThenRecoverProvider(
        fail_times=2,
        error_message="Temporary 503 with Bearer secret-tok-123",
    )
    runner = WorkerRunner(
        get_session_factory(),
        queue,
        settings,
        mail_provider=provider,
        retry_base_seconds=0.5,
    )

    sync_job = enqueue_sync_job(db_session, queue, account_id=account_id, actor_id="admin")

    # Attempt 1 -> retrying with delayed scheduling and redacted error.
    assert runner.run_once(timeout_seconds=0) is True
    db_session.expire_all()
    job_after_1 = db_session.get(Job, sync_job.id)
    assert job_after_1 is not None
    assert job_after_1.status == "retrying"
    assert job_after_1.attempts == 1
    assert job_after_1.next_run_at is not None
    assert job_after_1.last_error is not None
    assert "secret-tok-123" not in job_after_1.last_error
    assert "[REDACTED]" in job_after_1.last_error
    assert queue.queue_depth() == {"ready": 0, "delayed": 1}

    first_next_run = job_after_1.next_run_at
    first_delay = (first_next_run - job_after_1.updated_at).total_seconds()

    # Promote due delayed job -> Attempt 2 -> retrying with strictly larger next_run_at & delay.
    due = first_next_run + timedelta(seconds=1)
    runner.clock = Mock(return_value=due)
    assert queue.promote_due_delayed(now=due) == 1
    assert runner.run_once(timeout_seconds=0) is True
    db_session.expire_all()
    job_after_2 = db_session.get(Job, sync_job.id)
    assert job_after_2 is not None
    assert job_after_2.status == "retrying"
    assert job_after_2.attempts == 2
    assert job_after_2.next_run_at is not None
    assert job_after_2.next_run_at > first_next_run
    second_delay = (job_after_2.next_run_at - job_after_2.updated_at).total_seconds()
    assert second_delay > first_delay
    assert queue.queue_depth() == {"ready": 0, "delayed": 1}

    # Promote due delayed job -> Attempt 3 -> provider recovers -> succeeded.
    due = job_after_2.next_run_at + timedelta(seconds=1)
    runner.clock = Mock(return_value=due)
    assert queue.promote_due_delayed(now=due) == 1
    assert runner.run_once(timeout_seconds=0) is True
    db_session.expire_all()
    job_after_3 = db_session.get(Job, sync_job.id)
    assert job_after_3 is not None
    assert job_after_3.status == "succeeded"
    assert job_after_3.attempts == 3
    assert job_after_3.last_error is None
    assert job_after_3.next_run_at is None
    assert len(db_session.execute(select(Email)).scalars().all()) == 4

    retry_audits = (
        db_session.execute(
            select(AuditLog).where(
                AuditLog.action == "job_retrying",
                AuditLog.resource_id == sync_job.id,
            )
        )
        .scalars()
        .all()
    )
    assert len(retry_audits) == 2


def test_persistent_failure_dead_letter_and_replay(
    client: TestClient,
    db_session: Session,
) -> None:
    csrf_headers, account_id = _login_and_connect_mock(client)
    settings = get_settings()
    queue = RedisJobQueue(get_redis_client(settings))
    failing_provider = _AlwaysFailProvider(
        error_message="Upstream down with token ya29.super-secret-oauth-token",
        transient=True,
    )
    runner = WorkerRunner(
        get_session_factory(),
        queue,
        settings,
        mail_provider=failing_provider,
        retry_base_seconds=0.5,
    )

    sync_job = enqueue_sync_job(db_session, queue, account_id=account_id, actor_id="admin")

    # Exhaust all 3 attempts.
    for expected_attempt in (1, 2):
        assert runner.run_once(timeout_seconds=0) is True
        db_session.expire_all()
        retrying = db_session.get(Job, sync_job.id)
        assert retrying is not None
        assert retrying.status == "retrying"
        assert retrying.attempts == expected_attempt
        assert retrying.next_run_at is not None
        due = retrying.next_run_at + timedelta(seconds=1)
        runner.clock = Mock(return_value=due)
        assert queue.promote_due_delayed(now=due) == 1

    assert runner.run_once(timeout_seconds=0) is True
    db_session.expire_all()
    dlq_job = db_session.get(Job, sync_job.id)
    assert dlq_job is not None
    assert dlq_job.status == "dead_letter"
    assert dlq_job.attempts == 3
    assert dlq_job.last_error is not None
    assert "super-secret-oauth-token" not in dlq_job.last_error
    assert "[REDACTED]" in dlq_job.last_error

    # Replay requires CSRF header.
    assert client.post(f"/api/v1/jobs/{sync_job.id}/replay").status_code == 403

    # Replay via API resets job to queued with attempts=0.
    replay_resp = client.post(
        f"/api/v1/jobs/{sync_job.id}/replay",
        headers=csrf_headers,
    )
    assert replay_resp.status_code == 200
    assert replay_resp.json()["status"] == "queued"
    assert replay_resp.json()["attempts"] == 0
    assert replay_resp.json()["last_error"] is None

    # Provider recovers; run worker to complete replayed job.
    failing_provider.should_fail = False
    assert runner.run_once(timeout_seconds=0) is True
    db_session.expire_all()
    replayed = db_session.get(Job, sync_job.id)
    assert replayed is not None
    assert replayed.status == "succeeded"
    assert len(db_session.execute(select(Email)).scalars().all()) == 4

    # Replaying a non-dead-letter job must fail with 409 Conflict.
    assert (
        client.post(f"/api/v1/jobs/{sync_job.id}/replay", headers=csrf_headers).status_code == 409
    )

    # Drain queued analyze_email jobs before testing a non-transient sync job.
    while runner.run_once(timeout_seconds=0):
        pass

    # Non-transient failure transitions straight to dead_letter on first attempt.
    non_transient_provider = _AlwaysFailProvider(
        error_message="Invalid credentials",
        transient=False,
    )
    non_transient_runner = WorkerRunner(
        get_session_factory(),
        queue,
        settings,
        mail_provider=non_transient_provider,
    )
    nt_job = enqueue_sync_job(
        db_session,
        queue,
        account_id=account_id,
        actor_id="admin",
        idempotency_key="sync:non-transient-check",
    )
    assert non_transient_runner.run_once(timeout_seconds=0) is True
    db_session.expire_all()
    nt_after = db_session.get(Job, nt_job.id)
    assert nt_after is not None
    assert nt_after.status == "dead_letter"
    assert nt_after.attempts == 1


def test_partial_failure_persists_valid_messages_and_retries_failed_message(
    client: TestClient,
    db_session: Session,
) -> None:
    _csrf_headers, account_id = _login_and_connect_mock(client)
    settings = get_settings()
    queue = RedisJobQueue(get_redis_client(settings))
    provider = _PartialFailureProvider(failed_id="mock-msg-004")
    runner = WorkerRunner(
        get_session_factory(),
        queue,
        settings,
        mail_provider=provider,
    )

    sync_job = enqueue_sync_job(db_session, queue, account_id=account_id, actor_id="admin")
    assert runner.run_once(timeout_seconds=0) is True

    db_session.expire_all()
    finished_sync = db_session.get(Job, sync_job.id)
    account = db_session.get(OAuthAccount, account_id)
    assert finished_sync is not None
    assert account is not None
    assert finished_sync.status == "partial_failure"
    assert account.sync_status == "partial_failure"
    assert account.history_id == "mock-h-1"

    emails = db_session.execute(select(Email)).scalars().all()
    assert len(emails) == 3
    assert {e.provider_message_id for e in emails} == {
        "mock-msg-001",
        "mock-msg-002",
        "mock-msg-003",
    }

    retry_jobs = (
        db_session.execute(select(Job).where(Job.job_type == "ingest_message")).scalars().all()
    )
    assert len(retry_jobs) == 1
    assert retry_jobs[0].payload_json["provider_message_id"] == "mock-msg-004"

    # Provider recovers; drain queued analyze_email and ingest_message jobs.
    provider.recovered = True
    while runner.run_once(timeout_seconds=0):
        pass

    db_session.expire_all()
    account_after = db_session.get(OAuthAccount, account_id)
    retry_after = db_session.get(Job, retry_jobs[0].id)
    assert account_after is not None
    assert retry_after is not None
    assert retry_after.status == "succeeded"
    assert account_after.sync_status == "ok"
    assert account_after.last_error is None

    emails_after = db_session.execute(select(Email)).scalars().all()
    assert len(emails_after) == 4
    assert "mock-msg-004" in {e.provider_message_id for e in emails_after}


def test_savepoint_isolates_single_message_persistence_failure(
    client: TestClient,
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _csrf_headers, account_id = _login_and_connect_mock(client)
    settings = get_settings()
    queue = RedisJobQueue(get_redis_client(settings))
    real_persist = ingestion._persist_provider_message

    def _flaky_persist(
        db: Session,
        *,
        account_id: str,
        message: ProviderMessage,
    ) -> tuple[Email, bool]:
        if message.provider_message_id == "mock-msg-002":
            raise RuntimeError("simulated single-message DB failure")
        return real_persist(db, account_id=account_id, message=message)

    monkeypatch.setattr(ingestion, "_persist_provider_message", _flaky_persist)

    summary: dict[str, Any] = ingestion.ingest_account_emails(
        db_session,
        queue,
        account_id=account_id,
        settings=settings,
    )
    assert summary["ingested_count"] == 3
    assert summary["failed_message_ids"] == ["mock-msg-002"]
    assert summary["sync_status"] == "partial_failure"

    emails = db_session.execute(select(Email)).scalars().all()
    assert {e.provider_message_id for e in emails} == {
        "mock-msg-001",
        "mock-msg-003",
        "mock-msg-004",
    }

    # Restore real persistence and run retry job via worker.
    monkeypatch.setattr(ingestion, "_persist_provider_message", real_persist)
    runner = WorkerRunner(get_session_factory(), queue, settings)
    while runner.run_once(timeout_seconds=0):
        pass

    db_session.expire_all()
    account = db_session.get(OAuthAccount, account_id)
    assert account is not None
    assert account.sync_status == "ok"
    assert len(db_session.execute(select(Email)).scalars().all()) == 4
