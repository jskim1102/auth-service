"""Mark existing Google and Kakao accounts with an email as verified."""
# [한국어 요약] 기존 구글·카카오 계정의 email을 인증됨으로 표시 (데이터만 변경)
from alembic import op

revision = "56cb8b7f20a4"
down_revision = "aa038b574ef1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """email 있는 미인증 구글·카카오 사용자의 email_verified_at을 지금 시각으로 채우는 함수"""

    # email_verified_at이 생기기 전에 만든 계정 → 구글·카카오 email을 provider가 검증한 값으로 보고 인증 처리
    # google·kakao identity가 하나라도 있으면 local 계정도 포함, naver·local만 있는 계정은 제외
    op.execute("""
        UPDATE users SET email_verified_at = now()
        WHERE email IS NOT NULL AND email_verified_at IS NULL
          AND EXISTS (
              SELECT 1 FROM auth_identities
              WHERE user_id = users.id AND provider IN ('google', 'kakao')
          )
    """)


def downgrade() -> None:
    """아무것도 하지 않는 함수"""
    # backfill로 찍은 시각은 이후의 실제 인증 시각과 구분할 수 없음
    pass
