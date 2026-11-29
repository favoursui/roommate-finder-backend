"""Invalidate prior token generations when a password changes."""
import sqlalchemy as sa
from alembic import op

revision = "9d451a74c2fe"
down_revision = "e76a492da13b"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("users", "refresh_tokens"):
        op.add_column(table, sa.Column("session_version", sa.Integer(), nullable=False, server_default="0"))


def downgrade() -> None:
    for table in ("refresh_tokens", "users"):
        op.drop_column(table, "session_version")
