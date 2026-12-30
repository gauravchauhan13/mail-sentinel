"""Redis-backed ready and delayed job queue for background workers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast

import redis


def _to_utc(dt: datetime) -> datetime:
    """Normalize a datetime to UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _decode_job_id(value: str | bytes) -> str:
    """Normalize a Redis list/zset member to a string job identifier."""
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


class RedisJobQueue:
    """FIFO ready queue paired with a sorted-set delayed queue in Redis."""

    ready_key: str = "mail_assistant:jobs:ready"
    delayed_key: str = "mail_assistant:jobs:delayed"

    def __init__(
        self,
        client: redis.Redis,
        *,
        ready_key: str = "mail_assistant:jobs:ready",
        delayed_key: str = "mail_assistant:jobs:delayed",
    ) -> None:
        """Initialize the job queue with a Redis (or FakeRedis) client."""
        self._client = client
        self.ready_key = ready_key
        self.delayed_key = delayed_key

    def enqueue(self, job_id: str) -> None:
        """Push a job identifier onto the tail of the ready queue (FIFO)."""
        self._client.rpush(self.ready_key, job_id)

    def discard_ready(self, job_id: str) -> None:
        """Remove an analysis notification already handled by the local runner."""
        self._client.lrem(self.ready_key, 0, job_id)
        self._client.zrem(self.delayed_key, job_id)

    def enqueue_delayed(self, job_id: str, run_at: datetime) -> None:
        """Schedule a job identifier in the delayed sorted set at the UTC run_at timestamp."""
        score = _to_utc(run_at).timestamp()
        self._client.zadd(self.delayed_key, {job_id: score})

    def promote_due_delayed(self, *, now: datetime | None = None, limit: int = 100) -> int:
        """Move up to `limit` due delayed jobs into the ready queue and return count moved."""
        if limit <= 0:
            return 0

        now_utc = _to_utc(now) if now is not None else datetime.now(UTC)
        now_ts = now_utc.timestamp()

        due_entries = cast(
            list[Any],
            self._client.zrangebyscore(self.delayed_key, "-inf", now_ts, start=0, num=limit),
        )
        if not due_entries:
            return 0

        promoted_ids: list[str] = []
        for entry in due_entries:
            removed = cast(int, self._client.zrem(self.delayed_key, entry))
            if removed:
                promoted_ids.append(_decode_job_id(entry))

        if promoted_ids:
            self._client.rpush(self.ready_key, *promoted_ids)

        return len(promoted_ids)

    def pop_next(self, *, timeout_seconds: int = 1) -> str | None:
        """Promote due delayed jobs and pop the next ready job ID, or None if unavailable."""
        self.promote_due_delayed()

        if timeout_seconds <= 0:
            item = cast(str | bytes | None, self._client.lpop(self.ready_key))
            if item is None:
                return None
            return _decode_job_id(item)

        result = cast(
            tuple[Any, Any] | list[Any] | None,
            self._client.blpop([self.ready_key], timeout=timeout_seconds),
        )
        if not result:
            return None
        return _decode_job_id(result[1])

    def queue_depth(self) -> dict[str, int]:
        """Return current counts for ready and delayed queues."""
        ready_count = cast(int, self._client.llen(self.ready_key))
        delayed_count = cast(int, self._client.zcard(self.delayed_key))
        return {
            "ready": int(ready_count),
            "delayed": int(delayed_count),
        }
