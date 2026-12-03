"""Keep approved device public keys alongside the original chat key."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "ced491bd0281"
down_revision = "9bf02fd52aa1"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("chat_keys", sa.Column("device_keys", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")))


def downgrade():
    op.drop_column("chat_keys", "device_keys")
