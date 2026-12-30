"""Database engine and session management."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import get_settings

_engines: dict[str, Engine] = {}
_session_factories: dict[str, sessionmaker[Session]] = {}


def _resolve_database_url(database_url: str | None = None) -> str:
    return database_url if database_url is not None else get_settings().database_url


def _is_sqlite_memory(database_url: str) -> bool:
    return database_url.startswith("sqlite") and (
        database_url.endswith(":memory:") or database_url in {"sqlite://", "sqlite+pysqlite://"}
    )


def _enable_sqlite_foreign_keys(dbapi_connection: Any, connection_record: Any) -> None:
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


def get_engine(database_url: str | None = None) -> Engine:
    """Return a cached SQLAlchemy Engine for the given or configured URL."""
    resolved_url = _resolve_database_url(database_url)
    engine = _engines.get(resolved_url)
    if engine is not None:
        return engine

    kwargs: dict[str, Any] = {"future": True, "hide_parameters": True}
    if resolved_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if _is_sqlite_memory(resolved_url):
            kwargs["poolclass"] = StaticPool
    else:
        kwargs["pool_pre_ping"] = True

    engine = create_engine(resolved_url, **kwargs)
    if resolved_url.startswith("sqlite"):
        event.listen(engine, "connect", _enable_sqlite_foreign_keys)

    _engines[resolved_url] = engine
    return engine


def get_session_factory(database_url: str | None = None) -> sessionmaker[Session]:
    """Return a cached sessionmaker bound to the engine for the URL."""
    resolved_url = _resolve_database_url(database_url)
    factory = _session_factories.get(resolved_url)
    if factory is not None:
        return factory

    factory = sessionmaker(
        bind=get_engine(resolved_url),
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        class_=Session,
    )
    _session_factories[resolved_url] = factory
    return factory


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


def reset_db_cache() -> None:
    """Dispose cached engines and clear cached session factories."""
    for engine in _engines.values():
        engine.dispose()
    _engines.clear()
    _session_factories.clear()
