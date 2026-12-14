"""Index expiry columns for cleanup and refresh_tokens.user_id."""
# [한국어 요약] 만료 row 삭제용 expires_at index 5개 + 사용자별 refresh 조회용 user_id index 추가
from alembic import op

revision = "c41d7e0a9b52"
down_revision = "f36c8d250b17"
branch_labels = None
depends_on = None

_INDEXES = [
    ("refresh_tokens", "expires_at"),
    ("refresh_tokens", "user_id"),
    ("password_resets", "expires_at"),
    ("email_verifications", "expires_at"),
    ("oauth_states", "expires_at"),
    ("oauth_codes", "expires_at"),
]


def upgrade() -> None:
    """index 6개를 만드는 함수"""
    for table, column in _INDEXES:
        op.create_index(op.f(f"ix_{table}_{column}"), table, [column])


def downgrade() -> None:
    """index 6개를 지우는 함수"""
    for table, column in _INDEXES:
        op.drop_index(op.f(f"ix_{table}_{column}"), table_name=table)
