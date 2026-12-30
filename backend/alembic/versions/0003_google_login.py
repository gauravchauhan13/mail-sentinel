"""Bind verified Google identities and personal encrypted Gemini keys."""

import sqlalchemy as sa

from alembic import op

revision = "0003_google_login"
down_revision = "0002_reply_suggestions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("oauth_accounts", sa.Column("google_subject", sa.String(255)))
    op.add_column("oauth_accounts", sa.Column("gemini_key_enc", sa.Text()))
    op.create_index(
        "ix_oauth_accounts_google_subject", "oauth_accounts", ["google_subject"], unique=True
    )


def downgrade() -> None:
    op.drop_index("ix_oauth_accounts_google_subject", table_name="oauth_accounts")
    op.drop_column("oauth_accounts", "gemini_key_enc")
    op.drop_column("oauth_accounts", "google_subject")
