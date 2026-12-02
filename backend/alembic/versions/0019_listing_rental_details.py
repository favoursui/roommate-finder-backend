"""Keep published rental terms and private location separately."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "9bf02fd52aa1"
down_revision = "de3af416a879"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("listings", sa.Column("rental_details", JSONB()))
    op.add_column("listings", sa.Column("private_location", JSONB()))
    for field in ("monthly_rent", "security_deposit"):
        op.alter_column("listings", field, type_=sa.BigInteger(), existing_type=sa.Integer())


def downgrade():
    for field in ("monthly_rent", "security_deposit"):
        op.alter_column("listings", field, type_=sa.Integer(), existing_type=sa.BigInteger())
    op.drop_column("listings", "private_location")
    op.drop_column("listings", "rental_details")
