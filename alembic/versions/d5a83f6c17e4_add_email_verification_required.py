"""Require email verification for accounts created from now on."""
# [한국어 요약] 이메일 인증 전 로그인을 막을 계정을 표시하는 컬럼 추가, 이미 있는 계정은 모두 false
import sqlalchemy as sa
from alembic import op

revision = "d5a83f6c17e4"
down_revision = "c41d7e0a9b52"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """컬럼을 추가하는 함수 (기본값이 상수라 테이블을 다시 쓰지 않음)"""
    op.add_column(
        "users",
        sa.Column("email_verification_required", sa.Boolean(), server_default=sa.false(), nullable=False),
    )


def downgrade() -> None:
    """컬럼을 지우는 함수"""
    op.drop_column("users", "email_verification_required")
