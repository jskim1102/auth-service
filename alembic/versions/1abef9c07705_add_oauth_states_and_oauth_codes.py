"""add oauth_states and oauth_codes

Revision ID: 1abef9c07705
Revises: 45f972df44e3
Create Date: 2026-06-13 21:26:09.050946

"""
# [한국어 요약] SNS 로그인용 consume-once 테이블 2개 추가
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision 식별자 — Alembic이 down_revision을 따라 migration 순서(체인)를 이음
revision: str = '1abef9c07705'
down_revision: Union[str, None] = '45f972df44e3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """oauth_states·oauth_codes 테이블을 만드는 함수"""
    # ### Alembic autogenerate가 만든 명령 — 필요하면 손으로 고침 ###

    # authorize→callback 사이의 state (browser_hash 컬럼은 나중에 a7bd24c390e1에서 추가)
    op.create_table('oauth_states',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('state_hash', sa.String(), nullable=False),
    sa.Column('code_verifier', sa.String(), nullable=False),
    sa.Column('provider', sa.String(), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used', sa.Boolean(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('state_hash')
    )

    # callback→exchange 사이의 one-time code
    op.create_table('oauth_codes',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('code_hash', sa.String(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used', sa.Boolean(), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('code_hash')
    )
    # ### Alembic 명령 끝 ###


def downgrade() -> None:
    """oauth_codes·oauth_states 테이블을 지우는 함수"""
    # ### Alembic autogenerate가 만든 명령 — 필요하면 손으로 고침 ###
    op.drop_table('oauth_codes')
    op.drop_table('oauth_states')
    # ### Alembic 명령 끝 ###
