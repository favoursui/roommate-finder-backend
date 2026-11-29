"""Remember the stable Apple identity across email changes."""
import sqlalchemy as sa
from alembic import op

revision = "6ad24017b4c8"
down_revision = "9d451a74c2fe"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("apple_subject", sa.String(255), nullable=True))
    op.create_unique_constraint("uq_users_apple_subject", "users", ["apple_subject"])


def downgrade() -> None:
    op.drop_constraint("uq_users_apple_subject", "users", type_="unique")
    op.drop_column("users", "apple_subject")
