"""Clear unverified contact addresses from passwordless Naver-only accounts."""
from alembic import op

revision = "f36c8d250b17"
down_revision = "a7bd24c390e1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        UPDATE users SET email = NULL
        WHERE email IS NOT NULL AND password_hash IS NULL AND email_verified_at IS NULL
          AND EXISTS (
              SELECT 1 FROM auth_identities WHERE user_id = users.id AND provider = 'naver'
          )
          AND NOT EXISTS (
              SELECT 1 FROM auth_identities WHERE user_id = users.id AND provider <> 'naver'
          )
    """)


def downgrade() -> None:
    # The original users.email values cannot be recovered reliably.
    pass
