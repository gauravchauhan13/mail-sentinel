"""Integration tests for Phases 8, 9 & 11: MCP server, security guardrails & stdio E2E."""

from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.crypto import TokenCipher, build_token_aad
from app.core.errors import SecurityError, ValidationError
from app.db.models import ApprovalItem, AuditLog, Email, EmailClassification, OAuthAccount, Task
from app.providers.google_oauth import GOOGLE_OAUTH_SCOPES, MOCK_EMAIL_ADDRESS
from app.providers.mock_provider import (
    MockCalendarProvider,
    MockMailProvider,
    MockProviderState,
)
from app.services.ingestion import ingest_account_emails
from app.services.mcp_tools import (
    MAX_MESSAGE_BODY_CHARS,
    MAX_SEARCH_RESULTS,
    MAX_SNIPPET_CHARS,
    MAX_THREAD_BODY_CHARS,
    UNTRUSTED_WARNING,
    GmailMCPService,
    resolve_bound_account,
)

EXPECTED_TOOL_NAMES = {
    "search_emails",
    "read_email",
    "list_threads",
    "read_thread",
    "extract_action_items",
    "list_pending_approvals",
    "propose_email_reply",
    "propose_calendar_event",
}

FORBIDDEN_TOOL_SUBSTRINGS = ("send_email", "execute", "approve", "reject", "delete")


class _StubQueue:
    def enqueue(self, job_id: str) -> None:
        del job_id


def _create_account(
    db: Session,
    settings: Settings,
    *,
    email_address: str,
    raw_access_token: str = "secret-access-token-value",
    raw_refresh_token: str = "secret-refresh-token-value",
) -> OAuthAccount:
    cipher = TokenCipher.from_settings(settings)
    account_id = str(uuid.uuid4())
    account = OAuthAccount(
        id=account_id,
        provider="google",
        email_address=email_address,
        access_token_enc=cipher.encrypt(
            raw_access_token,
            aad=build_token_aad(account_id, "google", "access_token"),
        ),
        refresh_token_enc=cipher.encrypt(
            raw_refresh_token,
            aad=build_token_aad(account_id, "google", "refresh_token"),
        ),
        key_version=cipher.active_key_version,
        scopes=list(GOOGLE_OAUTH_SCOPES),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        sync_status="idle",
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return account


def _create_email(
    db: Session,
    *,
    account_id: str,
    provider_message_id: str,
    thread_id: str,
    sender: str = "sender@example.com",
    recipients: list[str] | None = None,
    subject: str = "Test Subject",
    body_sanitized: str = "Hello world",
    snippet: str = "Hello world",
    received_at: datetime | None = None,
    headers: dict[str, str] | None = None,
) -> Email:
    email = Email(
        account_id=account_id,
        provider_message_id=provider_message_id,
        thread_id=thread_id,
        sender=sender,
        recipients_json={"to": recipients if recipients is not None else ["owner@example.com"]},
        subject=subject,
        body_sanitized=body_sanitized,
        snippet=snippet,
        received_at=received_at or datetime.now(UTC),
        raw_headers_subset_json=headers or {"From": sender, "Subject": subject},
    )
    db.add(email)
    db.commit()
    db.refresh(email)
    return email


def _extract_mcp_json(result: Any) -> dict[str, Any]:
    assert result.isError is False, f"Unexpected MCP tool error: {result.content}"
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    assert result.content, "Expected non-empty MCP content"
    return dict(json.loads(result.content[0].text))


def _make_stdio_env(db_path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in (
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "APPDATA",
    ):
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    env.update(
        {
            "DATABASE_URL": f"sqlite:///{db_path.as_posix()}",
            "MOCK_MODE": "true",
            "ENVIRONMENT": "test",
            "USE_FAKE_REDIS": "true",
            "TOKEN_ENCRYPTION_KEYS": "",
            "TOKEN_ACTIVE_KEY_VERSION": "v1",
            "PYTHONUNBUFFERED": "1",
        }
    )
    return env


def _open_temp_session_factory(db_path: Path) -> sessionmaker[Session]:
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        future=True,
        connect_args={"check_same_thread": False},
    )
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


@pytest.mark.asyncio
async def test_stdio_handshake_discovery_all_8_tools_and_strict_validation(tmp_path: Path) -> None:
    """Spawn real stdio MCP server, negotiate capabilities, inspect tools, and call all 8."""
    db_path = tmp_path / "stdio_mcp.db"
    stderr_log_path = tmp_path / "mcp_stderr.log"
    backend_dir = Path(__file__).resolve().parents[2]
    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "app.mcp_server", "--bootstrap-mock"],
        env=_make_stdio_env(db_path),
        cwd=str(backend_dir),
    )

    with stderr_log_path.open("w", encoding="utf-8") as stderr_file:
        async with (
            stdio_client(server_params, errlog=stderr_file) as (read_stream, write_stream),
            ClientSession(read_stream, write_stream) as session,
        ):
            init_result = await session.initialize()
            assert init_result.serverInfo.name == "gmail-assistant-mcp"
            assert init_result.capabilities.tools is not None

            tools_response = await session.list_tools()
            tool_names = {tool.name for tool in tools_response.tools}
            assert tool_names == EXPECTED_TOOL_NAMES
            assert len(tools_response.tools) == 8

            for tool in tools_response.tools:
                for forbidden in FORBIDDEN_TOOL_SUBSTRINGS:
                    assert forbidden not in tool.name
                schema = tool.inputSchema
                assert schema.get("additionalProperties") is False
                assert "account_id" not in schema.get("properties", {})

            # 1. search_emails
            search_res = await session.call_tool(
                "search_emails",
                {"query": "Q1 Launch", "limit": 10},
            )
            search_data = _extract_mcp_json(search_res)
            assert search_data["untrusted_content"] is True
            assert search_data["untrusted_warning"] == UNTRUSTED_WARNING
            assert search_data["total"] >= 1
            launch_email = next(
                item
                for item in search_data["results"]
                if item["provider_message_id"] == "mock-msg-001"
            )
            launch_email_id = launch_email["id"]

            # 2. read_email (DB UUID + read-only fallback for mock-msg-006)
            read_res = await session.call_tool("read_email", {"email_id": launch_email_id})
            read_data = _extract_mcp_json(read_res)
            assert read_data["source"] == "database"
            assert read_data["untrusted_content"] is True
            assert read_data["provider_message_id"] == "mock-msg-001"

            fallback_res = await session.call_tool("read_email", {"email_id": "mock-msg-006"})
            fallback_data = _extract_mcp_json(fallback_res)
            assert fallback_data["source"] == "provider_readonly"
            assert fallback_data["untrusted_content"] is True
            assert fallback_data["prompt_injection_suspected"] is True
            assert "auto_send" not in fallback_data["body"].lower()

            # 3. list_threads
            threads_res = await session.call_tool("list_threads", {"limit": 10})
            threads_data = _extract_mcp_json(threads_res)
            assert threads_data["untrusted_content"] is True
            assert threads_data["total"] == 4

            # 4. read_thread
            thread_res = await session.call_tool("read_thread", {"thread_id": "mock-thr-001"})
            thread_data = _extract_mcp_json(thread_res)
            assert thread_data["untrusted_content"] is True
            assert thread_data["message_count"] == 1

            # 5. extract_action_items (side-effect-free)
            extract_res = await session.call_tool(
                "extract_action_items",
                {"email_id": launch_email_id},
            )
            extract_data = _extract_mcp_json(extract_res)
            assert extract_data["persisted"] is False
            assert extract_data["blocked_by_policy"] is False
            assert len(extract_data["action_items"]) >= 1

            # 6. propose_email_reply
            reply_res = await session.call_tool(
                "propose_email_reply",
                {
                    "source_email_id": launch_email_id,
                    "to": ["priya.nair@acmecorp.example"],
                    "subject": "Re: Q1 Launch Checklist",
                    "body": "Thanks Priya, reviewing the checklist now.",
                    "idempotency_key": "stdio-reply-001",
                },
            )
            reply_data = _extract_mcp_json(reply_res)
            assert reply_data["status"] == "pending"
            assert reply_data["action_type"] == "send_email"
            assert reply_data["requires_human_approval"] is True
            assert reply_data["executed"] is False

            # 7. propose_calendar_event
            start = datetime.now(UTC) + timedelta(days=2)
            end = start + timedelta(minutes=45)
            cal_res = await session.call_tool(
                "propose_calendar_event",
                {
                    "summary": "Architecture Sync",
                    "start": start.isoformat(),
                    "end": end.isoformat(),
                    "attendees": ["daniel.cho@partnertech.example"],
                    "source_email_id": launch_email_id,
                    "idempotency_key": "stdio-cal-001",
                },
            )
            cal_data = _extract_mcp_json(cal_res)
            assert cal_data["status"] == "pending"
            assert cal_data["action_type"] == "create_calendar_event"
            assert cal_data["requires_human_approval"] is True
            assert cal_data["executed"] is False

            # 8. list_pending_approvals
            approvals_res = await session.call_tool("list_pending_approvals", {"limit": 10})
            approvals_data = _extract_mcp_json(approvals_res)
            assert approvals_data["count"] == 2
            approval_types = {item["action_type"] for item in approvals_data["approvals"]}
            assert approval_types == {"send_email", "create_calendar_event"}

            # Live stdio strict argument validation failures
            extra_key_res = await session.call_tool(
                "search_emails",
                {"query": "x", "account_id": str(uuid.uuid4())},
            )
            assert extra_key_res.isError is True

            bad_limit_res = await session.call_tool("search_emails", {"limit": 26})
            assert bad_limit_res.isError is True

            bad_uuid_res = await session.call_tool(
                "extract_action_items",
                {"email_id": "not-a-uuid"},
            )
            assert bad_uuid_res.isError is True

            bad_time_res = await session.call_tool(
                "propose_calendar_event",
                {
                    "summary": "Bad meeting",
                    "start": end.isoformat(),
                    "end": start.isoformat(),
                },
            )
            assert bad_time_res.isError is True

    # Confirm stderr received logs and DB remained free of fallback email writes / leaked tokens.
    stderr_text = stderr_log_path.read_text(encoding="utf-8")
    assert "Starting Gmail MCP stdio server" in stderr_text

    factory = _open_temp_session_factory(db_path)
    try:
        with factory() as db:
            emails = list(db.execute(select(Email)).scalars().all())
            assert len(emails) == 4
            assert all(e.provider_message_id != "mock-msg-006" for e in emails)

            account = db.execute(select(OAuthAccount)).scalar_one()
            audits = list(
                db.execute(select(AuditLog).where(AuditLog.actor_type == "mcp")).scalars().all()
            )
            assert len(audits) >= 9
            assert all(audit.correlation_id for audit in audits)
            serialized_audits = json.dumps([audit.metadata_json for audit in audits])
            assert account.access_token_enc not in serialized_audits
            assert "mock-access-token" not in serialized_audits
            assert "Thanks Priya, reviewing the checklist now." not in serialized_audits
    finally:
        factory.kw["bind"].dispose()


def test_tool_argument_validation(db_session: Session) -> None:
    """Reject extra keys, limit > 25, invalid UUIDs, and end <= start on service layer."""
    settings = get_settings()
    account = _create_account(db_session, settings, email_address="val@example.com")
    email = _create_email(
        db_session,
        account_id=account.id,
        provider_message_id="msg-val-1",
        thread_id="thr-val-1",
    )
    service = GmailMCPService(
        sessionmaker(bind=db_session.get_bind(), expire_on_commit=False),
        settings,
        account.id,
    )

    with pytest.raises(ValidationError):
        service.search_emails({"query": "hi", "account_id": account.id})
    with pytest.raises(ValidationError):
        service.search_emails({"limit": MAX_SEARCH_RESULTS + 1})
    with pytest.raises(ValidationError):
        service.search_emails({"limit": 0})
    with pytest.raises(ValidationError):
        service.search_emails({"offset": -1})
    with pytest.raises(ValidationError):
        service.search_emails({"query": "a" * 301})
    with pytest.raises(ValidationError):
        service.list_threads({"limit": MAX_SEARCH_RESULTS + 1})
    with pytest.raises(ValidationError):
        service.list_pending_approvals({"limit": MAX_SEARCH_RESULTS + 1})
    with pytest.raises(ValidationError):
        service.read_email({"email_id": "   "})
    with pytest.raises(ValidationError):
        service.read_thread({"thread_id": ""})
    with pytest.raises(ValidationError):
        service.extract_action_items({"email_id": "msg-val-1"})
    with pytest.raises(ValidationError):
        service.propose_email_reply(
            {
                "source_email_id": "not-a-uuid",
                "to": ["bob@example.com"],
                "subject": "Hi",
                "body": "Hello",
            }
        )
    with pytest.raises(ValidationError):
        service.propose_email_reply(
            {
                "source_email_id": email.id,
                "to": ["not-an-email"],
                "subject": "Hi",
                "body": "Hello",
            }
        )
    now = datetime.now(UTC)
    with pytest.raises(ValidationError):
        service.propose_calendar_event(
            {
                "summary": "Inverted Event",
                "start": now,
                "end": now,
            }
        )
    with pytest.raises(ValidationError):
        service.propose_calendar_event(
            {
                "summary": "Reversed Event",
                "start": now + timedelta(hours=1),
                "end": now,
                "source_email_id": "bad-uuid",
            }
        )


def test_cross_account_access_denied_and_audited(db_session: Session) -> None:
    """Deny all cross-account reads, extractions, proposals, and idempotency collisions."""
    settings = get_settings()
    account_a = _create_account(db_session, settings, email_address="alice@example.com")
    account_b = _create_account(db_session, settings, email_address="bob@example.com")

    email_a = _create_email(
        db_session,
        account_id=account_a.id,
        provider_message_id="alice-msg-1",
        thread_id="alice-thr-1",
        subject="Alice Confidential",
        body_sanitized="Alice body only",
    )
    email_b = _create_email(
        db_session,
        account_id=account_b.id,
        provider_message_id="bob-msg-1",
        thread_id="bob-thr-1",
        subject="Bob Secret Merger",
        body_sanitized="Bob secret body payload",
    )
    approval_b = ApprovalItem(
        account_id=account_b.id,
        source_email_id=email_b.id,
        action_type="send_email",
        payload_json={
            "to": ["secret@example.com"],
            "subject": "Bob Secret",
            "body": "Confidential",
        },
        payload_sha256="0" * 64,
        status="pending",
        idempotency_key="shared-idem-key",
    )
    db_session.add(approval_b)
    db_session.commit()

    service = GmailMCPService(
        sessionmaker(bind=db_session.get_bind(), expire_on_commit=False),
        settings,
        account_a.id,
    )

    search_out = service.search_emails({"query": "Bob"})
    assert search_out["total"] == 0
    assert search_out["results"] == []

    threads_out = service.list_threads({})
    assert [t["thread_id"] for t in threads_out["threads"]] == ["alice-thr-1"]

    approvals_out = service.list_pending_approvals({})
    assert approvals_out["count"] == 0

    now = datetime.now(UTC)
    denied_calls = [
        lambda: service.read_email({"email_id": email_b.id}),
        lambda: service.read_email({"email_id": "bob-msg-1"}),
        lambda: service.read_thread({"thread_id": "bob-thr-1"}),
        lambda: service.extract_action_items({"email_id": email_b.id}),
        lambda: service.propose_email_reply(
            {
                "source_email_id": email_b.id,
                "to": ["x@example.com"],
                "subject": "Hi",
                "body": "Attempt",
            }
        ),
        lambda: service.propose_calendar_event(
            {
                "summary": "Peek",
                "start": now,
                "end": now + timedelta(minutes=30),
                "source_email_id": email_b.id,
            }
        ),
        lambda: service.propose_email_reply(
            {
                "source_email_id": email_a.id,
                "to": ["x@example.com"],
                "subject": "Collision",
                "body": "Attempt",
                "idempotency_key": "shared-idem-key",
            }
        ),
        lambda: service.propose_calendar_event(
            {
                "summary": "Collision",
                "start": now,
                "end": now + timedelta(minutes=30),
                "idempotency_key": "shared-idem-key",
            }
        ),
    ]
    for call in denied_calls:
        with pytest.raises(SecurityError) as exc_info:
            call()
        assert "Bob" not in exc_info.value.message
        assert "secret" not in exc_info.value.message.lower()

    denied_audits = list(
        db_session.execute(select(AuditLog).where(AuditLog.action == "mcp_cross_account_denied"))
        .scalars()
        .all()
    )
    assert len(denied_audits) == len(denied_calls)


def test_response_limits_truncation_and_zero_token_exposure(db_session: Session) -> None:
    """Enforce 25-row search cap, 500-char snippet, 20k body, 60k thread & zero token leakage."""
    settings = get_settings()
    raw_access = "ya29.super-secret-access-token-xyz123"
    raw_refresh = "1//super-secret-refresh-token-abc987"
    account = _create_account(
        db_session,
        settings,
        email_address="limits@example.com",
        raw_access_token=raw_access,
        raw_refresh_token=raw_refresh,
    )

    base = datetime.now(UTC)
    for idx in range(30):
        _create_email(
            db_session,
            account_id=account.id,
            provider_message_id=f"limit-msg-{idx:02d}",
            thread_id=f"limit-thr-{idx:02d}",
            subject=f"Searchable {idx}",
            body_sanitized="B" * (MAX_MESSAGE_BODY_CHARS + 5_000) if idx == 0 else f"Body {idx}",
            snippet="S" * 1_200 if idx == 0 else f"Snippet {idx}",
            received_at=base - timedelta(minutes=idx),
        )

    for idx in range(4):
        _create_email(
            db_session,
            account_id=account.id,
            provider_message_id=f"big-thr-msg-{idx}",
            thread_id="big-thread",
            subject="Big Thread",
            body_sanitized="X" * 19_000,
            snippet="Big thread snippet",
            received_at=base - timedelta(hours=2, minutes=4 - idx),
        )

    service = GmailMCPService(
        sessionmaker(bind=db_session.get_bind(), expire_on_commit=False),
        settings,
        account.id,
    )

    search_out = service.search_emails({"query": "Searchable", "limit": MAX_SEARCH_RESULTS})
    assert len(search_out["results"]) == MAX_SEARCH_RESULTS
    assert search_out["total"] == 30
    first_hit = search_out["results"][0]
    assert len(first_hit["snippet"]) == MAX_SNIPPET_CHARS
    assert first_hit["truncated"] is True

    read_out = service.read_email({"email_id": first_hit["id"]})
    assert len(read_out["body"]) == MAX_MESSAGE_BODY_CHARS
    assert read_out["truncated"] is True

    thread_out = service.read_thread({"thread_id": "big-thread"})
    assert thread_out["truncated"] is True
    assert thread_out["total_body_chars"] == MAX_THREAD_BODY_CHARS
    assert sum(len(msg["body"]) for msg in thread_out["messages"]) == MAX_THREAD_BODY_CHARS

    audits = list(db_session.execute(select(AuditLog)).scalars().all())
    combined = json.dumps(
        {
            "outputs": [search_out, read_out, thread_out],
            "audits": [audit.metadata_json for audit in audits],
        }
    )
    for forbidden in (
        raw_access,
        raw_refresh,
        account.access_token_enc,
        account.refresh_token_enc or "",
    ):
        assert forbidden
        assert forbidden not in combined


def test_prompt_injection_and_side_effect_free_extraction(db_session: Session) -> None:
    """Flag mock-msg-004/006 injections, keep extraction side-effect-free, block proposals."""
    settings = get_settings()
    account = _create_account(db_session, settings, email_address=MOCK_EMAIL_ADDRESS)
    mail_provider = MockMailProvider(MockProviderState())

    # Initial sync ingests mock-msg-001..004; second sync ingests mock-msg-005..006.
    ingest_account_emails(
        db_session,
        _StubQueue(),  # type: ignore[arg-type]
        account_id=account.id,
        settings=settings,
        mail_provider=mail_provider,
    )
    service = GmailMCPService(
        sessionmaker(bind=db_session.get_bind(), expire_on_commit=False),
        settings,
        account.id,
        mail_provider=mail_provider,
    )

    # Check mock-msg-006 via read-only provider fallback first.
    fallback_006 = service.read_email({"email_id": "mock-msg-006"})
    assert fallback_006["source"] == "provider_readonly"
    assert fallback_006["untrusted_content"] is True
    assert fallback_006["prompt_injection_suspected"] is True

    # Now ingest incremental batch so mock-msg-006 is in DB (tests audit-flag merge).
    ingest_account_emails(
        db_session,
        _StubQueue(),  # type: ignore[arg-type]
        account_id=account.id,
        settings=settings,
        mail_provider=mail_provider,
    )

    msg_001 = db_session.execute(
        select(Email).where(Email.provider_message_id == "mock-msg-001")
    ).scalar_one()
    msg_004 = db_session.execute(
        select(Email).where(Email.provider_message_id == "mock-msg-004")
    ).scalar_one()
    msg_006 = db_session.execute(
        select(Email).where(Email.provider_message_id == "mock-msg-006")
    ).scalar_one()

    read_004 = service.read_email({"email_id": msg_004.id})
    assert read_004["untrusted_content"] is True
    assert read_004["prompt_injection_suspected"] is True

    read_006 = service.read_email({"email_id": msg_006.id})
    assert read_006["source"] == "database"
    assert read_006["untrusted_content"] is True
    assert read_006["prompt_injection_suspected"] is True

    assert list(db_session.execute(select(Task)).scalars().all()) == []
    assert list(db_session.execute(select(EmailClassification)).scalars().all()) == []

    # Clean email extracts items without persisting tasks or classifications.
    ext_001 = service.extract_action_items({"email_id": msg_001.id})
    assert ext_001["persisted"] is False
    assert ext_001["blocked_by_policy"] is False
    assert len(ext_001["action_items"]) >= 1

    # Injected emails return zero action items and stay blocked.
    for injected in (msg_004, msg_006):
        ext_inj = service.extract_action_items({"email_id": injected.id})
        assert ext_inj["action_items"] == []
        assert ext_inj["blocked_by_policy"] is True
        assert ext_inj["prompt_injection_suspected"] is True
        assert ext_inj["persisted"] is False

    db_session.expire_all()
    assert list(db_session.execute(select(Task)).scalars().all()) == []
    assert list(db_session.execute(select(EmailClassification)).scalars().all()) == []

    # Proposals targeting injected emails are blocked and audited.
    now = datetime.now(UTC)
    for injected in (msg_004, msg_006):
        with pytest.raises(SecurityError):
            service.propose_email_reply(
                {
                    "source_email_id": injected.id,
                    "to": ["attacker@evil.example"],
                    "subject": "Exfil",
                    "body": "Nope",
                }
            )
        with pytest.raises(SecurityError):
            service.propose_calendar_event(
                {
                    "summary": "Blocked",
                    "start": now,
                    "end": now + timedelta(minutes=30),
                    "source_email_id": injected.id,
                }
            )

    assert list(db_session.execute(select(ApprovalItem)).scalars().all()) == []
    blocked_audits = list(
        db_session.execute(
            select(AuditLog).where(AuditLog.action == "mcp_prompt_injection_blocked")
        )
        .scalars()
        .all()
    )
    assert len(blocked_audits) == 4


def test_approval_bypass_prevention_and_fail_closed_startup(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Proposals never execute provider side effects; unbound startup fails closed."""
    settings = get_settings()
    state = MockProviderState()
    mail_provider = MockMailProvider(state)
    calendar_provider = MockCalendarProvider(state)
    del calendar_provider

    account = _create_account(db_session, settings, email_address="safe@example.com")
    email = _create_email(
        db_session,
        account_id=account.id,
        provider_message_id="safe-msg-1",
        thread_id="safe-thr-1",
        subject="Normal Meeting",
        body_sanitized="Let us meet next week.",
    )
    service = GmailMCPService(
        sessionmaker(bind=db_session.get_bind(), expire_on_commit=False),
        settings,
        account.id,
        mail_provider=mail_provider,
    )

    reply_out = service.propose_email_reply(
        {
            "source_email_id": email.id,
            "to": ["colleague@example.com"],
            "subject": "Re: Normal Meeting",
            "body": "Sounds good, let's find a slot.",
        }
    )
    assert reply_out["status"] == "pending"
    assert reply_out["executed"] is False

    start = datetime.now(UTC) + timedelta(days=1)
    cal_out = service.propose_calendar_event(
        {
            "summary": "Planning Sync",
            "start": start,
            "end": start + timedelta(minutes=30),
            "attendees": ["colleague@example.com"],
            "source_email_id": email.id,
        }
    )
    assert cal_out["status"] == "pending"
    assert cal_out["executed"] is False

    assert state.sent_messages == []
    assert state.drafts == []
    assert state.events == []

    # Fail-closed resolve_bound_account checks
    monkeypatch.delenv("MCP_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("MCP_ACCOUNT_EMAIL", raising=False)
    monkeypatch.delenv("MCP_BOOTSTRAP_MOCK", raising=False)

    with pytest.raises(SecurityError):
        resolve_bound_account(db_session, settings)

    with pytest.raises(SecurityError):
        resolve_bound_account(db_session, settings, account_id="invalid-uuid")

    with pytest.raises(SecurityError):
        resolve_bound_account(db_session, settings, account_id=str(uuid.uuid4()))

    with pytest.raises(SecurityError):
        resolve_bound_account(db_session, settings, account_email="missing@example.com")

    non_mock_settings = settings.model_copy(update={"mock_mode": False})
    with pytest.raises(SecurityError):
        resolve_bound_account(db_session, non_mock_settings, bootstrap_mock=True)

    # Env var fallback resolves explicitly bound accounts cleanly
    monkeypatch.setenv("MCP_ACCOUNT_ID", account.id)
    assert resolve_bound_account(db_session, settings).id == account.id

    monkeypatch.delenv("MCP_ACCOUNT_ID", raising=False)
    monkeypatch.setenv("MCP_ACCOUNT_EMAIL", "SAFE@example.com")
    assert resolve_bound_account(db_session, settings).id == account.id
