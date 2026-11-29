"""Remember the stable Facebook identity across email changes."""
import sqlalchemy as sa
from alembic import op

revision = "7fc18419a162"
down_revision = "6ad24017b4c8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("facebook_subject", sa.String(255), nullable=True))
    op.create_unique_constraint("uq_users_facebook_subject", "users", ["facebook_subject"])


def downgrade() -> None:
    op.drop_constraint("uq_users_facebook_subject", "users", type_="unique")
    op.drop_column("users", "facebook_subject")
