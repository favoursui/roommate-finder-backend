"""Record daily listing view counts for lister analytics."""
from alembic import op
import sqlalchemy as sa

revision = "e76a492da13b"
down_revision = "d65f3b890e2c"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("listing_daily_views",
        sa.Column("listing_id", sa.String(36), sa.ForeignKey("listings.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("day", sa.Date(), primary_key=True),
        sa.Column("views", sa.Integer(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("listing_daily_views")
