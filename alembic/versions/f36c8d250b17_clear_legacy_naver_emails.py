"""Clear unverified contact addresses from passwordless Naver-only accounts."""
# [한국어 요약] 비밀번호 없는 네이버 전용 계정의 미인증 email 비우기 (데이터만 변경, v1.1.1)
from alembic import op

revision = "f36c8d250b17"
down_revision = "a7bd24c390e1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """조건에 맞는 네이버 전용 계정의 users.email을 NULL로 비우는 함수"""

    # 네이버 email은 사용자가 바꿀 수 있는 연락처라 소유 검증이 안 된 값 (v1.1.0부터 불신)
    # 남아 있으면 같은 주소의 계정 합치기·조회에 쓰일 수 있음, auth_identities.email은 그대로 둠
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
    """아무것도 하지 않는 함수"""
    # 원래 users.email 값을 믿을 만하게 되살릴 수 없음
    pass
