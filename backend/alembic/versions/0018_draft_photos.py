"""Store ordered private listing draft photos."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "de3af416a879"
down_revision = "7fc18419a162"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("draft_photos", JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "draft_photos")
