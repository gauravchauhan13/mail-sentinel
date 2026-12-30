"""Append-only audit logging service with secret redaction and payload hashing."""

import hashlib
import json
from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import correlation_id_ctx, redact_secrets
from app.db.models import AuditLog


def compute_payload_sha256(payload: Any) -> str:
    """Compute a deterministic SHA-256 hex digest for an arbitrary payload."""
    canonical = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    *,
    actor_type: str,
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    metadata: dict[str, Any] | None = None,
    payload: Any | None = None,
) -> AuditLog:
    """Create and flush an append-only AuditLog entry with redacted metadata."""
    redacted_metadata = redact_secrets(metadata) if metadata is not None else {}
    metadata_json = redacted_metadata if isinstance(redacted_metadata, dict) else {}

    entry = AuditLog(
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        correlation_id=correlation_id_ctx.get(),
        payload_sha256=compute_payload_sha256(payload) if payload is not None else None,
        metadata_json=metadata_json,
    )
    db.add(entry)
    db.flush()
    return entry
