"""Bind new OAuth states to a browser nonce."""
import sqlalchemy as sa
from alembic import op

revision = "a7bd24c390e1"
down_revision = "56cb8b7f20a4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("oauth_states", sa.Column("browser_hash", sa.String(), nullable=True))


def downgrade() -> None:
    op.drop_column("oauth_states", "browser_hash")
