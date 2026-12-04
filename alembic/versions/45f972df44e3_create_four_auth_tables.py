"""create four auth tables

Revision ID: 45f972df44e3
Revises: 
Create Date: 2026-06-12 13:53:22.926562

"""
# [한국어 요약] 첫 revision — 인증 테이블 4개 생성
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision 식별자 — Alembic이 down_revision을 따라 migration 순서(체인)를 이음
revision: str = '45f972df44e3'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """인증 테이블 4개(users·auth_identities·password_resets·refresh_tokens)와 chain_id 인덱스를 만드는 함수"""
    # ### Alembic autogenerate가 만든 명령 — 필요하면 손으로 고침 ###
    op.create_table('users',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('email', sa.String(), nullable=False),  # b23f467001cb에서 nullable로 바뀜
    sa.Column('username', sa.String(), nullable=True),
    sa.Column('password_hash', sa.String(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('email'),
    sa.UniqueConstraint('username')
    )
    op.create_table('auth_identities',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('provider', sa.String(), nullable=False),
    sa.Column('provider_uid', sa.String(), nullable=False),
    sa.Column('email', sa.String(), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('provider', 'provider_uid', name='uq_provider_uid')
    )
    op.create_table('password_resets',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('token_hash', sa.String(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('used', sa.Boolean(), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('token_hash')
    )
    op.create_table('refresh_tokens',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('token_hash', sa.String(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('chain_id', sa.Uuid(), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('revoked', sa.Boolean(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('token_hash')
    )

    # reuse detection 때 chain 전체를 revoke하는 조회용
    op.create_index(op.f('ix_refresh_tokens_chain_id'), 'refresh_tokens', ['chain_id'], unique=False)
    # ### Alembic 명령 끝 ###


def downgrade() -> None:
    """upgrade로 만든 인덱스와 테이블 4개를 FK 역순으로 지우는 함수"""
    # ### Alembic autogenerate가 만든 명령 — 필요하면 손으로 고침 ###
    op.drop_index(op.f('ix_refresh_tokens_chain_id'), table_name='refresh_tokens')
    op.drop_table('refresh_tokens')
    op.drop_table('password_resets')
    op.drop_table('auth_identities')
    op.drop_table('users')
    # ### Alembic 명령 끝 ###
