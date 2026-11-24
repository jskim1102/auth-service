"""Mark existing Google and Kakao accounts with an email as verified."""
from alembic import op

revision = "56cb8b7f20a4"
down_revision = "aa038b574ef1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        UPDATE users SET email_verified_at = now()
        WHERE email IS NOT NULL AND email_verified_at IS NULL
          AND EXISTS (
              SELECT 1 FROM auth_identities
              WHERE user_id = users.id AND provider IN ('google', 'kakao')
          )
    """)


def downgrade() -> None:
    # Backfilled timestamps cannot be distinguished from subsequent verifications.
    pass
