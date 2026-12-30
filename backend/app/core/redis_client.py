"""Redis client factory supporting real Redis and FakeRedis for offline/test runs."""

from __future__ import annotations

from contextlib import suppress
from typing import Any, cast

import redis

from app.core.config import Settings, get_settings

_clients: dict[tuple[str, str], Any] = {}


def get_redis_client(settings: Settings | None = None) -> redis.Redis:
    """Return a cached Redis client (or FakeRedis in fake/test mode)."""
    resolved = settings if settings is not None else get_settings()
    use_fake = resolved.use_fake_redis or (
        resolved.environment == "test" and "use_fake_redis" not in resolved.model_fields_set
    )
    cache_key = ("fake", "memory") if use_fake else ("real", resolved.redis_url)

    cached = _clients.get(cache_key)
    if cached is not None:
        return cast(redis.Redis, cached)

    if use_fake:
        import fakeredis

        client: Any = fakeredis.FakeRedis(decode_responses=True)
    else:
        client = redis.Redis.from_url(
            resolved.redis_url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )

    _clients[cache_key] = client
    return cast(redis.Redis, client)


def reset_redis_cache() -> None:
    """Close and clear all cached Redis/FakeRedis clients."""
    for client in _clients.values():
        with suppress(OSError, redis.RedisError):
            client.close()
    _clients.clear()
