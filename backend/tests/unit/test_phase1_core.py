"""Phase 1 unit tests: config validation, AEAD crypto, audit immutability, Alembic, probes."""

from __future__ import annotations

import base64
import os
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from alembic import command
from app.core.config import Settings, clear_settings_cache
from app.core.crypto import TokenCipher, build_token_aad
from app.core.errors import AppError, CryptoError, SecurityError
from app.core.logging import redact_secrets
from app.db.models import AuditLog, Email, OAuthAccount
from app.db.session import get_engine, reset_db_cache
from app.main import create_app


def _make_b64_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


def test_startup_secret_validation_requires_keys_outside_mock_and_test() -> None:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        environment="prod",
        mock_mode=False,
        token_encryption_keys="",
        session_secret="",
        google_client_id="",
        google_client_secret="",
    )
    with pytest.raises(ValueError, match="TOKEN_ENCRYPTION_KEYS"):
        settings.validate_startup_secrets()

    with pytest.raises(CryptoError, match="TOKEN_ENCRYPTION_KEYS required"):
        TokenCipher.from_settings(settings)

    settings_missing_session = Settings(
        _env_file=None,  # type: ignore[call-arg]
        environment="prod",
        mock_mode=False,
        token_encryption_keys=_make_b64_key(),
        session_secret="too-short",
        google_client_id="cid",
        google_client_secret="csecret",
    )
    with pytest.raises(ValueError, match="SESSION_SECRET"):
        settings_missing_session.validate_startup_secrets()


def test_token_cipher_mock_mode_deterministic_key() -> None:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        environment="test",
        mock_mode=True,
        token_encryption_keys="",
    )
    cipher_a = TokenCipher.from_settings(settings)
    cipher_b = TokenCipher.from_settings(settings)
    assert cipher_a.active_key_version == "v1-mock"

    aad = build_token_aad("acct-1", "google", "access_token")
    envelope = cipher_a.encrypt("secret-token", aad=aad)
    assert envelope.startswith("v1:v1-mock:")
    assert cipher_b.decrypt(envelope, aad=aad) == "secret-token"


def test_token_cipher_single_raw_key_encrypt_decrypt_and_nonce_uniqueness() -> None:
    raw_key = _make_b64_key()
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        environment="prod",
        mock_mode=False,
        token_encryption_keys=raw_key,
        token_active_key_version="v1",
        session_secret="a" * 32,
        google_client_id="gid",
        google_client_secret="gsec",
    )
    cipher = TokenCipher.from_settings(settings)
    assert cipher.active_key_version == "v1"

    aad = build_token_aad("acct-42", "google", "refresh_token")
    env1 = cipher.encrypt("1//mock-refresh-token", aad=aad)
    env2 = cipher.encrypt("1//mock-refresh-token", aad=aad)
    assert env1 != env2
    assert env1.startswith("v1:v1:")
    assert cipher.decrypt(env1, aad=aad) == "1//mock-refresh-token"
    assert cipher.decrypt(env2, aad=aad) == "1//mock-refresh-token"


def test_token_cipher_rotation_tamper_and_aad_mismatch() -> None:
    k1 = _make_b64_key()
    k2 = _make_b64_key()
    ring = f"v1:{k1},v2:{k2}"

    cipher_v1 = TokenCipher.from_settings(
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            environment="test",
            mock_mode=True,
            token_encryption_keys=ring,
            token_active_key_version="v1",
        )
    )
    cipher_v2 = TokenCipher.from_settings(
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            environment="test",
            mock_mode=True,
            token_encryption_keys=ring,
            token_active_key_version="v2",
        )
    )

    aad = build_token_aad("acct-99", "google", "access_token")
    old_env = cipher_v1.encrypt("ya29.secret-value", aad=aad)
    assert old_env.startswith("v1:v1:")

    rotated_env = cipher_v2.rotate(old_env, aad=aad)
    assert rotated_env.startswith("v1:v2:")
    assert cipher_v2.decrypt(rotated_env, aad=aad) == "ya29.secret-value"

    wrong_aad = build_token_aad("acct-100", "google", "access_token")
    with pytest.raises(CryptoError):
        cipher_v2.decrypt(rotated_env, aad=wrong_aad)

    version, kid, nonce_b64, ct_b64 = rotated_env.split(":")
    tampered_ct_bytes = bytearray(base64.urlsafe_b64decode(ct_b64 + "=="))
    tampered_ct_bytes[0] ^= 0xFF
    tampered_ct = base64.urlsafe_b64encode(bytes(tampered_ct_bytes)).decode("ascii")
    with pytest.raises(CryptoError):
        cipher_v2.decrypt(f"{version}:{kid}:{nonce_b64}:{tampered_ct}", aad=aad)

    tampered_nonce_bytes = bytearray(base64.urlsafe_b64decode(nonce_b64 + "=="))
    tampered_nonce_bytes[0] ^= 0x01
    tampered_nonce = base64.urlsafe_b64encode(bytes(tampered_nonce_bytes)).decode("ascii")
    with pytest.raises(CryptoError):
        cipher_v2.decrypt(f"{version}:{kid}:{tampered_nonce}:{ct_b64}", aad=aad)

    with pytest.raises(CryptoError):
        cipher_v2.decrypt("malformed-envelope", aad=aad)

    with pytest.raises(CryptoError):
        cipher_v2.decrypt(f"v1:v99:{nonce_b64}:{ct_b64}", aad=aad)


def test_audit_log_orm_update_and_delete_blocked(db_session: Session) -> None:
    entry = AuditLog(
        actor_type="system",
        actor_id="worker-1",
        action="email.synced",
        resource_type="email",
        resource_id="email-123",
        correlation_id="cid-abc",
        payload_sha256="0" * 64,
        metadata_json={"ok": True},
    )
    db_session.add(entry)
    db_session.commit()
    entry_id = entry.id

    entry.action = "email.tampered"
    with pytest.raises(SecurityError, match="append-only"):
        db_session.flush()
    db_session.rollback()

    persisted = db_session.get(AuditLog, entry_id)
    assert persisted is not None
    assert persisted.action == "email.synced"
    assert persisted.created_at.tzinfo == UTC

    db_session.delete(persisted)
    with pytest.raises(SecurityError, match="append-only"):
        db_session.flush()
    db_session.rollback()

    assert db_session.get(AuditLog, entry_id) is not None


def test_sqlite_foreign_keys_enabled(db_session: Session) -> None:
    bad_email = Email(
        account_id="00000000-0000-4000-8000-000000000001",
        provider_message_id="msg-1",
        thread_id="thread-1",
        sender="sender@example.com",
        recipients_json={"to": ["user@example.com"]},
        subject="Hello",
        body_sanitized="Body",
        snippet="Body",
        received_at=datetime.now(UTC),
        raw_headers_subset_json={},
    )
    db_session.add(bad_email)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    account = OAuthAccount(
        provider="google",
        email_address="user@example.com",
        access_token_enc="v1:v1-mock:abc:def",
        key_version="v1-mock",
        scopes=["gmail.readonly"],
    )
    db_session.add(account)
    db_session.commit()
    assert len(account.id) == 36
    assert account.created_at.tzinfo == UTC


def test_redact_secrets_masks_keys_and_token_patterns() -> None:
    payload = {
        "user": "alice@example.com",
        "access_token": "ya29.super-secret",
        "refresh_token": "1//refresh-secret",
        "nested": {
            "client_secret": "s3cr3t",
            "password": "hunter2",
            "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "note": "Header Bearer abc.def.ghi and ya29.inlineToken and 1//inlineRefresh",
        },
        "items": [{"api_key": "sk-12345", "ok": "visible"}],
    }
    redacted = redact_secrets(payload)
    assert redacted["user"] == "alice@example.com"
    assert redacted["access_token"] == "[REDACTED]"
    assert redacted["refresh_token"] == "[REDACTED]"
    assert redacted["nested"]["client_secret"] == "[REDACTED]"
    assert redacted["nested"]["password"] == "[REDACTED]"
    assert redacted["nested"]["authorization"] == "[REDACTED]"
    assert "abc.def.ghi" not in redacted["nested"]["note"]
    assert "ya29.inlineToken" not in redacted["nested"]["note"]
    assert "1//inlineRefresh" not in redacted["nested"]["note"]
    assert redacted["items"][0]["api_key"] == "[REDACTED]"
    assert redacted["items"][0]["ok"] == "visible"


def test_alembic_upgrade_downgrade_upgrade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    db_file = tmp_path / "alembic_roundtrip.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    monkeypatch.setenv("ALEMBIC_DATABASE_URL", db_url)
    clear_settings_cache()
    reset_db_cache()

    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    expected_tables = {
        "oauth_accounts",
        "emails",
        "email_classifications",
        "tasks",
        "approval_items",
        "jobs",
        "audit_logs",
    }

    try:
        command.upgrade(cfg, "head")
        tables_after_up = set(inspect(get_engine(db_url)).get_table_names())
        assert expected_tables.issubset(tables_after_up)

        command.downgrade(cfg, "base")
        tables_after_down = set(inspect(get_engine(db_url)).get_table_names())
        assert expected_tables.isdisjoint(tables_after_down)

        command.upgrade(cfg, "head")
        tables_after_reup = set(inspect(get_engine(db_url)).get_table_names())
        assert expected_tables.issubset(tables_after_reup)
    finally:
        reset_db_cache()
        clear_settings_cache()


def test_healthz_readyz_headers_and_app_error_handler(client: TestClient) -> None:
    health_resp = client.get("/healthz", headers={"X-Correlation-ID": "cid-test-123"})
    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "ok"}
    assert health_resp.headers["X-Correlation-ID"] == "cid-test-123"
    assert health_resp.headers["X-Content-Type-Options"] == "nosniff"
    assert health_resp.headers["X-Frame-Options"] == "DENY"
    assert health_resp.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"

    ready_resp = client.get("/readyz")
    assert ready_resp.status_code == 200
    assert ready_resp.json() == {
        "status": "ready",
        "checks": {"database": "ok", "redis": "ok"},
    }
    assert ready_resp.headers["X-Correlation-ID"]


def test_readyz_returns_503_when_redis_unavailable(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    failing_redis = MagicMock()
    failing_redis.ping.side_effect = RuntimeError("redis down")
    monkeypatch.setattr("app.main.get_redis_client", lambda settings=None: failing_redis)

    app = create_app()
    with TestClient(app) as c:
        resp = c.get("/readyz")
    assert resp.status_code == 503
    assert resp.json()["status"] == "not_ready"
    assert resp.json()["checks"]["redis"] == "error"
    assert resp.json()["checks"]["database"] == "ok"


def test_app_error_handler_returns_structured_redacted_json(isolated_env: Path) -> None:
    app = create_app()

    @app.get("/_test_error")
    async def _test_error() -> None:
        raise AppError(
            "boom",
            code="test_boom",
            status_code=418,
            details={"access_token": "ya29.leak", "info": "safe"},
        )

    with TestClient(app) as c:
        resp = c.get("/_test_error", headers={"X-Correlation-ID": "cid-err-1"})
    assert resp.status_code == 418
    body = resp.json()
    assert body["error"]["code"] == "test_boom"
    assert body["error"]["message"] == "boom"
    assert body["error"]["details"] == {"access_token": "[REDACTED]", "info": "safe"}
    assert body["correlation_id"] == "cid-err-1"
