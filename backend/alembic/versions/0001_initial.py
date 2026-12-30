"""Initial portable schema with append-only audit log enforcement."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0001_initial"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _guid_type() -> Any:
    return sa.CHAR(length=36).with_variant(postgresql.UUID(as_uuid=False), "postgresql")


def _json_type() -> Any:
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def _utc_datetime_type() -> sa.DateTime:
    return sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "oauth_accounts",
        sa.Column("id", _guid_type(), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("email_address", sa.String(length=320), nullable=False),
        sa.Column("access_token_enc", sa.Text(), nullable=False),
        sa.Column("refresh_token_enc", sa.Text(), nullable=True),
        sa.Column("key_version", sa.String(length=32), nullable=False),
        sa.Column("scopes", _json_type(), nullable=False),
        sa.Column("expires_at", _utc_datetime_type(), nullable=True),
        sa.Column("history_id", sa.String(length=128), nullable=True),
        sa.Column("sync_status", sa.String(length=32), nullable=False),
        sa.Column("last_synced_at", _utc_datetime_type(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", _utc_datetime_type(), nullable=False),
        sa.Column("updated_at", _utc_datetime_type(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_oauth_accounts"),
        sa.UniqueConstraint(
            "provider",
            "email_address",
            name="uq_oauth_accounts_provider_email_address",
        ),
    )

    op.create_table(
        "emails",
        sa.Column("id", _guid_type(), nullable=False),
        sa.Column("account_id", _guid_type(), nullable=False),
        sa.Column("provider_message_id", sa.String(length=255), nullable=False),
        sa.Column("thread_id", sa.String(length=255), nullable=False),
        sa.Column("sender", sa.String(length=320), nullable=False),
        sa.Column("recipients_json", _json_type(), nullable=False),
        sa.Column("subject", sa.String(length=1000), nullable=False),
        sa.Column("body_sanitized", sa.Text(), nullable=False),
        sa.Column("snippet", sa.Text(), nullable=False),
        sa.Column("received_at", _utc_datetime_type(), nullable=False),
        sa.Column("raw_headers_subset_json", _json_type(), nullable=False),
        sa.Column("created_at", _utc_datetime_type(), nullable=False),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["oauth_accounts.id"],
            name="fk_emails_account_id_oauth_accounts",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_emails"),
        sa.UniqueConstraint(
            "account_id",
            "provider_message_id",
            name="uq_emails_account_id_provider_message_id",
        ),
    )
    op.create_index("ix_emails_account_id", "emails", ["account_id"], unique=False)
    op.create_index("ix_emails_thread_id", "emails", ["thread_id"], unique=False)
    op.create_index("ix_emails_received_at", "emails", ["received_at"], unique=False)

    op.create_table(
        "email_classifications",
        sa.Column("id", _guid_type(), nullable=False),
        sa.Column("email_id", _guid_type(), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("priority", sa.String(length=32), nullable=False),
        sa.Column("requires_reply", sa.Boolean(), nullable=False),
        sa.Column("meeting_intent", sa.Boolean(), nullable=False),
        sa.Column("prompt_injection_suspected", sa.Boolean(), nullable=False),
        sa.Column("injection_signals_json", _json_type(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("model_version", sa.String(length=128), nullable=False),
        sa.Column("created_at", _utc_datetime_type(), nullable=False),
        sa.ForeignKeyConstraint(
            ["email_id"],
            ["emails.id"],
            name="fk_email_classifications_email_id_emails",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_email_classifications"),
        sa.UniqueConstraint("email_id", name="uq_email_classifications_email_id"),
    )
    op.create_index(
        "ix_email_classifications_category",
        "email_classifications",
        ["category"],
        unique=False,
    )
    op.create_index(
        "ix_email_classifications_priority",
        "email_classifications",
        ["priority"],
        unique=False,
    )

    op.create_table(
        "tasks",
        sa.Column("id", _guid_type(), nullable=False),
        sa.Column("account_id", _guid_type(), nullable=False),
        sa.Column("source_email_id", _guid_type(), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("owner", sa.String(length=320), nullable=True),
        sa.Column("due_at", _utc_datetime_type(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("priority", sa.String(length=32), nullable=False),
        sa.Column("dedup_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", _utc_datetime_type(), nullable=False),
        sa.Column("updated_at", _utc_datetime_type(), nullable=False),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["oauth_accounts.id"],
            name="fk_tasks_account_id_oauth_accounts",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_email_id"],
            ["emails.id"],
            name="fk_tasks_source_email_id_emails",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_tasks"),
        sa.UniqueConstraint(
            "source_email_id",
            "dedup_hash",
            name="uq_tasks_source_email_id_dedup_hash",
        ),
    )
    op.create_index("ix_tasks_account_id", "tasks", ["account_id"], unique=False)
    op.create_index("ix_tasks_source_email_id", "tasks", ["source_email_id"], unique=False)
    op.create_index("ix_tasks_due_at", "tasks", ["due_at"], unique=False)
    op.create_index("ix_tasks_status", "tasks", ["status"], unique=False)

    op.create_table(
        "approval_items",
        sa.Column("id", _guid_type(), nullable=False),
        sa.Column("account_id", _guid_type(), nullable=False),
        sa.Column("source_email_id", _guid_type(), nullable=True),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("payload_json", _json_type(), nullable=False),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("claim_token", sa.String(length=64), nullable=True),
        sa.Column("claimed_at", _utc_datetime_type(), nullable=True),
        sa.Column("decided_by", sa.String(length=128), nullable=True),
        sa.Column("decided_at", _utc_datetime_type(), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=True),
        sa.Column("execution_attempts", sa.Integer(), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("external_ref_id", sa.String(length=255), nullable=True),
        sa.Column("delivery_uncertain", sa.Boolean(), nullable=False),
        sa.Column("executed_at", _utc_datetime_type(), nullable=True),
        sa.Column("created_at", _utc_datetime_type(), nullable=False),
        sa.Column("updated_at", _utc_datetime_type(), nullable=False),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["oauth_accounts.id"],
            name="fk_approval_items_account_id_oauth_accounts",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["source_email_id"],
            ["emails.id"],
            name="fk_approval_items_source_email_id_emails",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_approval_items"),
        sa.UniqueConstraint("idempotency_key", name="uq_approval_items_idempotency_key"),
    )
    op.create_index("ix_approval_items_account_id", "approval_items", ["account_id"], unique=False)
    op.create_index(
        "ix_approval_items_source_email_id",
        "approval_items",
        ["source_email_id"],
        unique=False,
    )
    op.create_index(
        "ix_approval_items_action_type",
        "approval_items",
        ["action_type"],
        unique=False,
    )
    op.create_index("ix_approval_items_status", "approval_items", ["status"], unique=False)

    op.create_table(
        "jobs",
        sa.Column("id", _guid_type(), nullable=False),
        sa.Column("job_type", sa.String(length=64), nullable=False),
        sa.Column("account_id", _guid_type(), nullable=True),
        sa.Column("payload_json", _json_type(), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("next_run_at", _utc_datetime_type(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("locked_at", _utc_datetime_type(), nullable=True),
        sa.Column("created_at", _utc_datetime_type(), nullable=False),
        sa.Column("updated_at", _utc_datetime_type(), nullable=False),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["oauth_accounts.id"],
            name="fk_jobs_account_id_oauth_accounts",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_jobs"),
        sa.UniqueConstraint("idempotency_key", name="uq_jobs_idempotency_key"),
    )
    op.create_index("ix_jobs_job_type", "jobs", ["job_type"], unique=False)
    op.create_index("ix_jobs_account_id", "jobs", ["account_id"], unique=False)
    op.create_index("ix_jobs_status", "jobs", ["status"], unique=False)
    op.create_index("ix_jobs_next_run_at", "jobs", ["next_run_at"], unique=False)
    op.create_index("ix_jobs_status_next_run_at", "jobs", ["status", "next_run_at"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", _guid_type(), nullable=False),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=True),
        sa.Column("payload_sha256", sa.String(length=64), nullable=True),
        sa.Column("metadata_json", _json_type(), nullable=False),
        sa.Column("created_at", _utc_datetime_type(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
    )
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"], unique=False)
    op.create_index(
        "ix_audit_logs_correlation_id",
        "audit_logs",
        ["correlation_id"],
        unique=False,
    )
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"], unique=False)
    op.create_index(
        "ix_audit_logs_resource",
        "audit_logs",
        ["resource_type", "resource_id"],
        unique=False,
    )

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'audit_logs are append-only';
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        op.execute(
            """
            CREATE TRIGGER audit_logs_immutable_trigger
            BEFORE UPDATE OR DELETE ON audit_logs
            FOR EACH ROW
            EXECUTE FUNCTION prevent_audit_log_mutation();
            """
        )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS audit_logs_immutable_trigger ON audit_logs;")
        op.execute("DROP FUNCTION IF EXISTS prevent_audit_log_mutation();")

    op.drop_index("ix_audit_logs_resource", table_name="audit_logs")
    op.drop_index("ix_audit_logs_created_at", table_name="audit_logs")
    op.drop_index("ix_audit_logs_correlation_id", table_name="audit_logs")
    op.drop_index("ix_audit_logs_action", table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_index("ix_jobs_status_next_run_at", table_name="jobs")
    op.drop_index("ix_jobs_next_run_at", table_name="jobs")
    op.drop_index("ix_jobs_status", table_name="jobs")
    op.drop_index("ix_jobs_account_id", table_name="jobs")
    op.drop_index("ix_jobs_job_type", table_name="jobs")
    op.drop_table("jobs")

    op.drop_index("ix_approval_items_status", table_name="approval_items")
    op.drop_index("ix_approval_items_action_type", table_name="approval_items")
    op.drop_index("ix_approval_items_source_email_id", table_name="approval_items")
    op.drop_index("ix_approval_items_account_id", table_name="approval_items")
    op.drop_table("approval_items")

    op.drop_index("ix_tasks_status", table_name="tasks")
    op.drop_index("ix_tasks_due_at", table_name="tasks")
    op.drop_index("ix_tasks_source_email_id", table_name="tasks")
    op.drop_index("ix_tasks_account_id", table_name="tasks")
    op.drop_table("tasks")

    op.drop_index("ix_email_classifications_priority", table_name="email_classifications")
    op.drop_index("ix_email_classifications_category", table_name="email_classifications")
    op.drop_table("email_classifications")

    op.drop_index("ix_emails_received_at", table_name="emails")
    op.drop_index("ix_emails_thread_id", table_name="emails")
    op.drop_index("ix_emails_account_id", table_name="emails")
    op.drop_table("emails")

    op.drop_table("oauth_accounts")
