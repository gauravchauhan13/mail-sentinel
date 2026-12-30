"""Retry backoff and scheduling utilities for background worker jobs."""

from __future__ import annotations

import random
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

MIN_BACKOFF_SECONDS = 0.1
MAX_JITTER_RATIO = 0.5


def compute_backoff_seconds(
    attempt: int,
    *,
    base_seconds: float = 2.0,
    max_seconds: float = 300.0,
    jitter_ratio: float = 0.2,
    rng: Callable[[], float] | None = None,
) -> float:
    """Compute exponential backoff seconds with bounded symmetric jitter."""
    bounded_jitter = max(0.0, min(MAX_JITTER_RATIO, jitter_ratio))
    rand_fn = rng if rng is not None else random.random

    exponent = max(0, attempt - 1)
    base_delay = min(max_seconds, base_seconds * (2**exponent))

    # Map sample from [0.0, 1.0] into [-bounded_jitter, +bounded_jitter].
    sample = max(0.0, min(1.0, float(rand_fn())))
    jitter_multiplier = 1.0 + ((2.0 * sample - 1.0) * bounded_jitter)

    return max(MIN_BACKOFF_SECONDS, base_delay * jitter_multiplier)


def next_retry_at(
    attempt: int,
    *,
    now: datetime | None = None,
    base_seconds: float = 2.0,
    max_seconds: float = 300.0,
    jitter_ratio: float = 0.2,
    rng: Callable[[], float] | None = None,
) -> datetime:
    """Return a UTC-aware timestamp strictly in the future for the next retry."""
    if now is None:
        base_now = datetime.now(UTC)
    elif now.tzinfo is None:
        base_now = now.replace(tzinfo=UTC)
    else:
        base_now = now.astimezone(UTC)

    delay_seconds = compute_backoff_seconds(
        attempt,
        base_seconds=base_seconds,
        max_seconds=max_seconds,
        jitter_ratio=jitter_ratio,
        rng=rng,
    )
    return base_now + timedelta(seconds=delay_seconds)
