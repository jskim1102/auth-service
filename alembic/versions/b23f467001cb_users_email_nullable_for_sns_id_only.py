"""users email nullable for sns id-only

Revision ID: b23f467001cb
Revises: 1abef9c07705
Create Date: 2026-06-18 14:51:41.088191

"""
# [한국어 요약] email을 안 주는 SNS 로그인도 가입할 수 있게 users.email을 NULL 허용으로 변경 (#26)
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision 식별자 — Alembic이 down_revision을 따라 migration 순서(체인)를 이음
revision: str = 'b23f467001cb'
down_revision: Union[str, None] = '1abef9c07705'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """users.email 컬럼의 NOT NULL 제약을 푸는 함수"""
    # ### Alembic autogenerate가 만든 명령 — 필요하면 손으로 고침 ###
    op.alter_column('users', 'email',
               existing_type=sa.VARCHAR(),
               nullable=True)
    # ### Alembic 명령 끝 ###


def downgrade() -> None:
    """users.email을 다시 NOT NULL로 되돌리는 함수 (NULL row가 있으면 DB가 거절)"""
    # ### Alembic autogenerate가 만든 명령 — 필요하면 손으로 고침 ###
    op.alter_column('users', 'email',
               existing_type=sa.VARCHAR(),
               nullable=False)
    # ### Alembic 명령 끝 ###
