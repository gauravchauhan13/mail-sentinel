"""Retain policy-checked suggestions for the draft editor."""

import sqlalchemy as sa

from alembic import op

revision = "0002_reply_suggestions"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("email_classifications", sa.Column("proposed_reply_subject", sa.String(300)))
    op.add_column("email_classifications", sa.Column("proposed_reply_body", sa.Text()))


def downgrade() -> None:
    with op.batch_alter_table("email_classifications") as batch:
        batch.drop_column("proposed_reply_body")
        batch.drop_column("proposed_reply_subject")
