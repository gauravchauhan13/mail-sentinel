"""Shared pytest fixtures with isolated SQLite DB and mock/fake dependencies."""

from __future__ import annotations

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session

import app.db.models  # noqa: F401
from app.core.config import clear_settings_cache
from app.core.redis_client import get_redis_client, reset_redis_cache
from app.db.base import Base
from app.db.session import get_engine, get_session_factory, reset_db_cache
from app.main import create_app
from app.providers.mock_provider import reset_mock_state


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[Path, None, None]:
    db_path = tmp_path / "test_mail_assistant.db"
    external_db_url = os.getenv("TEST_DATABASE_URL", "").strip()
    use_external = bool(external_db_url)
    if use_external and os.getenv("ALLOW_DISPOSABLE_TEST_SERVICES") != "yes":
        pytest.fail(
            "External tests truncate tables and flush Redis. Use disposable services and set ALLOW_DISPOSABLE_TEST_SERVICES=yes."
        )

    monkeypatch.setenv(
        "DATABASE_URL",
        external_db_url if use_external else f"sqlite:///{db_path.as_posix()}",
    )
    monkeypatch.setenv("MOCK_MODE", "true")
    monkeypatch.setenv(
        "USE_FAKE_REDIS",
        os.getenv("USE_FAKE_REDIS", "false") if use_external else "true",
    )
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("TOKEN_ENCRYPTION_KEYS", "")
    monkeypatch.setenv("TOKEN_ACTIVE_KEY_VERSION", "v1")
    monkeypatch.delenv("ALEMBIC_DATABASE_URL", raising=False)

    clear_settings_cache()
    reset_redis_cache()
    reset_mock_state()
    reset_db_cache()

    engine = get_engine()
    if use_external:
        Base.metadata.create_all(bind=engine)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "TRUNCATE TABLE audit_logs, jobs, approval_items, tasks, "
                    "email_classifications, emails, oauth_accounts RESTART IDENTITY CASCADE"
                )
            )
        get_redis_client().flushdb()
    else:
        Base.metadata.create_all(bind=engine)

    try:
        yield db_path
    finally:
        if use_external:
            get_redis_client().flushdb()
        reset_db_cache()
        reset_mock_state()
        reset_redis_cache()
        clear_settings_cache()


@pytest.fixture()
def db_session(isolated_env: Path) -> Generator[Session, None, None]:
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(isolated_env: Path) -> Generator[TestClient, None, None]:
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client
