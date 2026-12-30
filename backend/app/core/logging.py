"""Structured logging helpers with correlation IDs and secret redaction."""

import logging
import re
from contextvars import ContextVar
from typing import Any

correlation_id_ctx: ContextVar[str | None] = ContextVar("correlation_id", default=None)

_SENSITIVE_KEY_RE = re.compile(
    r"(token|secret|password|authorization|api_key|refresh_token|access_token|cookie|credential)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_GOOGLE_ACCESS_TOKEN_RE = re.compile(r"\bya29\.[A-Za-z0-9\-_]+")
_GOOGLE_REFRESH_TOKEN_RE = re.compile(r"\b1//[A-Za-z0-9\-_]+")


def _redact_string(text: str) -> str:
    """Mask bearer and Google OAuth token patterns inside plain strings."""
    masked = _BEARER_RE.sub(r"\1[REDACTED]", text)
    masked = _GOOGLE_ACCESS_TOKEN_RE.sub("[REDACTED]", masked)
    masked = _GOOGLE_REFRESH_TOKEN_RE.sub("[REDACTED]", masked)
    return masked


def redact_secrets(value: Any) -> Any:
    """Recursively redact sensitive dict keys and token patterns from log payloads."""
    if isinstance(value, dict):
        redacted: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and _SENSITIVE_KEY_RE.search(key):
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = redact_secrets(item)
        return redacted
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_secrets(item) for item in value)
    if isinstance(value, str):
        return _redact_string(value)
    return value


class _CorrelationAndRedactionFilter(logging.Filter):
    """Inject correlation_id and redact sensitive patterns in log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.correlation_id = correlation_id_ctx.get() or "-"
        if isinstance(record.msg, str):
            record.msg = _redact_string(record.msg)
        elif isinstance(record.msg, (dict, list, tuple)):
            record.msg = redact_secrets(record.msg)

        if record.args:
            if isinstance(record.args, dict):
                record.args = redact_secrets(record.args)
            elif isinstance(record.args, tuple):
                record.args = tuple(redact_secrets(arg) for arg in record.args)
        return True


def configure_logging(level: str = "INFO") -> None:
    """Configure root logging with correlation ID context and secret redaction."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler()
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s %(levelname)s [%(name)s] [cid=%(correlation_id)s] %(message)s"
        )
    )
    handler.addFilter(_CorrelationAndRedactionFilter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(numeric_level)
    root_logger.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    """Return a named logger."""
    return logging.getLogger(name)
