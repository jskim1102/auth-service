"""Bind new OAuth states to a browser nonce."""
# [한국어 요약] OAuth state를 시작한 브라우저에 묶기 위한 컬럼 추가 (v1.1.0 로그인 CSRF 수정)
import sqlalchemy as sa
from alembic import op

revision = "a7bd24c390e1"
down_revision = "56cb8b7f20a4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """oauth_states에 browser_hash 컬럼(NULL 허용)을 추가하는 함수"""

    # NULL 허용: 기존 row를 깨지 않기 위함, NULL인 옛 state는 callback에서 소비 불가
    #   → 진행 중이던 SNS 로그인은 다시 시작해야 함
    op.add_column("oauth_states", sa.Column("browser_hash", sa.String(), nullable=True))


def downgrade() -> None:
    """oauth_states.browser_hash 컬럼을 지우는 함수"""
    op.drop_column("oauth_states", "browser_hash")
