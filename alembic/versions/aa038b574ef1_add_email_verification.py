"""Add email verification tokens and timestamp."""
# [한국어 요약] 이메일 인증용 컬럼·테이블 추가 (v1.1.0)
import sqlalchemy as sa
from alembic import op

revision = "aa038b574ef1"
down_revision = "b23f467001cb"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """users.email_verified_at 컬럼과 email_verifications 테이블을 추가하는 함수"""

    # NULL 허용 → 기존 사용자는 모두 미인증(NULL)으로 시작
    op.add_column("users", sa.Column("email_verified_at", sa.DateTime(timezone=True)))
    op.create_table(
        "email_verifications",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("token_hash", sa.String(), unique=True, nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used", sa.Boolean(), server_default=sa.false(), nullable=False),
    )


def downgrade() -> None:
    """email_verifications 테이블과 users.email_verified_at 컬럼을 지우는 함수"""
    op.drop_table("email_verifications")
    op.drop_column("users", "email_verified_at")
