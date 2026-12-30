"""Task deduplication, idempotent persistence, listing, creation, and updates."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, ValidationError
from app.db.models import Email, Task
from app.providers.protocols import ExtractedActionItem
from app.services.audit import record_audit_event

_WS_RE = re.compile(r"\s+")
VALID_TASK_PRIORITIES = frozenset({"low", "medium", "high", "urgent"})
VALID_TASK_STATUSES = frozenset({"open", "in_progress", "done", "cancelled", "dismissed"})


def _is_valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return True


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _normalize_text(value: str | None) -> str:
    if not value:
        return ""
    return _WS_RE.sub(" ", value).strip().lower()


def compute_task_dedup_hash(title: str, owner: str | None) -> str:
    """Compute SHA-256 hex digest from normalized lowercased title and owner."""
    canonical = f"{_normalize_text(title)}\x1f{_normalize_text(owner)}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def upsert_tasks_from_analysis(
    db: Session,
    *,
    account_id: str,
    source_email_id: str,
    items: list[ExtractedActionItem],
) -> list[Task]:
    """Idempotently persist extracted action items keyed by (source_email_id, dedup_hash)."""
    if not items:
        return []

    persisted: list[Task] = []
    seen_hashes: set[str] = set()

    for item in items:
        title = item.title.strip()
        if not title:
            continue
        owner = item.owner.strip() if item.owner and item.owner.strip() else None
        dedup_hash = compute_task_dedup_hash(title, owner)
        if dedup_hash in seen_hashes:
            continue
        seen_hashes.add(dedup_hash)

        existing = db.execute(
            select(Task).where(
                Task.source_email_id == source_email_id,
                Task.dedup_hash == dedup_hash,
            )
        ).scalar_one_or_none()
        if existing is not None:
            persisted.append(existing)
            continue

        task = Task(
            account_id=account_id,
            source_email_id=source_email_id,
            title=title[:500],
            description=item.description.strip(),
            owner=owner[:320] if owner is not None else None,
            due_at=_ensure_utc(item.due_at) if item.due_at is not None else None,
            status="open",
            priority=item.priority,
            dedup_hash=dedup_hash,
        )
        try:
            with db.begin_nested():
                db.add(task)
                db.flush()
            persisted.append(task)
        except IntegrityError:
            raced = db.execute(
                select(Task).where(
                    Task.source_email_id == source_email_id,
                    Task.dedup_hash == dedup_hash,
                )
            ).scalar_one_or_none()
            if raced is None:
                raise
            persisted.append(raced)

    return persisted


def list_tasks(
    db: Session,
    *,
    status: str | None = None,
    priority: str | None = None,
    source_email_id: str | None = None,
    account_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[Task]:
    """List persisted tasks with optional status, priority, source_email, and account filters."""
    stmt = select(Task)
    if status is not None:
        stmt = stmt.where(Task.status == status)
    if priority is not None:
        stmt = stmt.where(Task.priority == priority)
    if source_email_id is not None:
        if not _is_valid_uuid(source_email_id):
            return []
        stmt = stmt.where(Task.source_email_id == source_email_id)
    if account_id is not None:
        if not _is_valid_uuid(account_id):
            return []
        stmt = stmt.where(Task.account_id == account_id)

    stmt = (
        stmt.order_by(Task.due_at.is_(None).asc(), Task.due_at.asc(), Task.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.execute(stmt).scalars().all())


def create_manual_task(
    db: Session,
    *,
    account_id: str,
    source_email_id: str,
    title: str,
    description: str,
    owner: str | None,
    due_at: datetime | None,
    priority: str,
    actor_id: str,
) -> Task:
    """Create a manual task linked to an existing Email and record an audit log entry."""
    clean_title = title.strip()
    if not clean_title:
        raise ValidationError("Task title must not be empty", code="invalid_task_title")
    if priority not in VALID_TASK_PRIORITIES:
        raise ValidationError(
            f"Invalid task priority '{priority}'",
            code="invalid_task_priority",
        )
    if not _is_valid_uuid(source_email_id):
        raise NotFoundError("Email not found", code="email_not_found")
    email = db.get(Email, source_email_id)
    if email is None:
        raise NotFoundError("Email not found", code="email_not_found")
    if email.account_id != account_id:
        raise ValidationError(
            "Task account_id must match the source email's account_id",
            code="account_mismatch",
        )

    clean_owner = owner.strip()[:320] if owner and owner.strip() else None
    dedup_hash = compute_task_dedup_hash(clean_title, clean_owner)
    existing = db.execute(
        select(Task).where(
            Task.source_email_id == source_email_id,
            Task.dedup_hash == dedup_hash,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise ConflictError(
            "A task with this title and owner already exists for the source email",
            code="task_duplicate",
        )

    task = Task(
        account_id=account_id,
        source_email_id=source_email_id,
        title=clean_title[:500],
        description=description.strip(),
        owner=clean_owner,
        due_at=_ensure_utc(due_at) if due_at is not None else None,
        status="open",
        priority=priority,
        dedup_hash=dedup_hash,
    )
    db.add(task)
    db.flush()

    record_audit_event(
        db,
        actor_type="user",
        actor_id=actor_id,
        action="task_created",
        resource_type="task",
        resource_id=task.id,
        metadata={
            "account_id": task.account_id,
            "source_email_id": task.source_email_id,
            "priority": task.priority,
            "status": task.status,
            "dedup_hash": task.dedup_hash,
        },
    )
    db.commit()
    db.refresh(task)
    return task


def update_task(
    db: Session,
    *,
    task_id: str,
    actor_id: str,
    status: str | None = None,
    priority: str | None = None,
    owner: str | None = None,
    due_at: datetime | None = None,
) -> Task:
    """Update task fields with validation and append an audit log entry."""
    if not _is_valid_uuid(task_id):
        raise NotFoundError("Task not found", code="task_not_found")
    task = db.get(Task, task_id)
    if task is None:
        raise NotFoundError("Task not found", code="task_not_found")

    changed: dict[str, str | None] = {}
    if status is not None:
        if status not in VALID_TASK_STATUSES:
            raise ValidationError(f"Invalid task status '{status}'", code="invalid_task_status")
        task.status = status
        changed["status"] = status

    if priority is not None:
        if priority not in VALID_TASK_PRIORITIES:
            raise ValidationError(
                f"Invalid task priority '{priority}'",
                code="invalid_task_priority",
            )
        task.priority = priority
        changed["priority"] = priority

    if owner is not None:
        clean_owner = owner.strip()[:320] if owner.strip() else None
        new_hash = compute_task_dedup_hash(task.title, clean_owner)
        if new_hash != task.dedup_hash:
            collision = db.execute(
                select(Task).where(
                    Task.source_email_id == task.source_email_id,
                    Task.dedup_hash == new_hash,
                    Task.id != task.id,
                )
            ).scalar_one_or_none()
            if collision is not None:
                raise ConflictError(
                    "Another task with this title and owner already exists for the source email",
                    code="task_duplicate",
                )
            task.dedup_hash = new_hash
        task.owner = clean_owner
        changed["owner"] = clean_owner

    if due_at is not None:
        normalized_due = _ensure_utc(due_at)
        task.due_at = normalized_due
        changed["due_at"] = normalized_due.isoformat()

    task.updated_at = datetime.now(UTC)
    record_audit_event(
        db,
        actor_type="user",
        actor_id=actor_id,
        action="task_updated",
        resource_type="task",
        resource_id=task.id,
        metadata={
            "account_id": task.account_id,
            "source_email_id": task.source_email_id,
            "changed": changed,
        },
    )
    db.commit()
    db.refresh(task)
    return task
