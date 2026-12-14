"""만료된 토큰 row를 하루에 한 번 지우는 파일"""
import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from app.db import _session_factory
from app.models import EmailVerification, OAuthCode, OAuthState, PasswordReset, RefreshToken

logger = logging.getLogger(__name__)

# 만료 직전에 시작된 토큰 갱신과 겹치지 않게 두는 여유
GRACE = timedelta(hours=1)

INTERVAL_SECONDS = 24 * 60 * 60
RETRY_SECONDS = 60 * 60


async def delete_expired(session_factory: async_sessionmaker[AsyncSession]) -> bool:
    """만료된 토큰 row를 지우고, 모든 테이블에서 성공했는지 돌려주는 함수"""
    cutoff = datetime.now(timezone.utc) - GRACE
    statements = [
        delete(model).where(model.expires_at < cutoff)
        for model in (PasswordReset, EmailVerification, OAuthState, OAuthCode)
    ]
    # refresh token은 같은 로그인(chain)이 모두 만료됐을 때만 한꺼번에 지움
    # → 이어지는 세션의 만료된 row는 로그인 시각 계산과 재사용 감지에 필요함
    alive = aliased(RefreshToken)
    statements.append(
        delete(RefreshToken).where(
            RefreshToken.expires_at < cutoff,
            ~select(alive.id)
            .where(alive.chain_id == RefreshToken.chain_id, alive.expires_at >= cutoff)
            .exists(),
        )
    )

    # 테이블마다 따로 commit → 하나가 실패해도 나머지는 지우고, 여러 테이블의 lock을 함께 잡지 않음
    succeeded = True
    for statement in statements:
        try:
            async with session_factory.begin() as session:
                await session.execute(statement)
        except Exception as exc:
            logger.warning("Expired row cleanup failed: %s (%s)", statement.table.name, type(exc).__name__)
            succeeded = False
    return succeeded


async def cleanup_loop() -> None:
    """앱이 떠 있는 동안 만료된 row를 주기적으로 지우는 함수 (main.py의 lifespan이 실행)"""

    # 여러 인스턴스가 동시에 실행해도 같은 row를 지울 뿐이라 별도 잠금 없음
    while True:
        succeeded = await delete_expired(_session_factory)
        await asyncio.sleep(INTERVAL_SECONDS if succeeded else RETRY_SECONDS)
