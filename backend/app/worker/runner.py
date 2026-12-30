"""CLI entrypoint for running the background job worker daemon."""

from __future__ import annotations

import signal
from types import FrameType

from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.core.redis_client import get_redis_client
from app.db.session import get_session_factory
from app.worker.jobs import WorkerRunner
from app.worker.queue import RedisJobQueue

logger = get_logger(__name__)


def main() -> None:
    """Start the background worker loop with graceful SIGINT/SIGTERM shutdown."""
    settings = get_settings()
    settings.validate_startup_secrets()
    configure_logging()

    session_factory = get_session_factory(settings.database_url)
    queue = RedisJobQueue(get_redis_client(settings))
    runner = WorkerRunner(
        session_factory=session_factory,
        queue=queue,
        settings=settings,
    )

    def _handle_stop(signum: int, frame: FrameType | None) -> None:
        del frame
        logger.info("Received signal %s; requesting graceful worker shutdown", signum)
        runner.request_stop()

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    runner.run_forever(poll_timeout=1)


if __name__ == "__main__":
    main()
