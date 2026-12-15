"""만료된 토큰 row와 오래 인증하지 않은 계정을 하루에 한 번 지우는 파일"""
import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from app.db import _session_factory
from app.models import AuthIdentity, EmailVerification, OAuthCode, OAuthState, PasswordReset, RefreshToken, User

logger = logging.getLogger(__name__)

# 만료 직전에 시작된 토큰 갱신과 겹치지 않게 두는 여유
GRACE = timedelta(hours=1)

# 가입 후 이 기간 안에 이메일을 인증하지 않은 계정은 삭제
UNVERIFIED_ACCOUNT_LIFETIME = timedelta(days=7)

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


async def delete_unverified_accounts(session_factory: async_sessionmaker[AsyncSession]) -> bool:
    """가입 후 7일 동안 인증하지 않은 계정을 지우고, 모두 성공했는지 돌려주는 함수"""

    # 로그인 차단 도입 전 계정과 SNS 계정은 email_verification_required가 False라 대상이 아님
    abandoned = (
        User.email_verification_required,
        User.email_verified_at.is_(None),
        User.created_at < datetime.now(timezone.utc) - UNVERIFIED_ACCOUNT_LIFETIME,
    )
    try:
        async with session_factory() as session:
            user_ids = (await session.scalars(select(User.id).where(*abandoned))).all()
    except Exception as exc:
        logger.warning("Unverified account cleanup failed: lookup (%s)", type(exc).__name__)
        return False

    # 계정마다 따로 commit → 하나를 지우지 못해도 나머지는 지움
    succeeded = True
    for user_id in user_ids:
        try:
            async with session_factory.begin() as session:
                # 조회한 뒤 인증했을 수 있으므로 잠그고 다시 확인, 인증 처리 중인 계정은 건너뜀
                locked = select(User.id).where(User.id == user_id, *abandoned).with_for_update(skip_locked=True)
                if await session.scalar(locked) is None:
                    continue
                # 로그인한 적이 없으므로 refresh_tokens·oauth_codes는 없어야 함
                # → 있으면 FK 때문에 실패해 계정이 그대로 남음
                for model in (EmailVerification, PasswordReset, AuthIdentity):
                    await session.execute(delete(model).where(model.user_id == user_id))
                await session.execute(delete(User).where(User.id == user_id))
        except Exception as exc:
            logger.warning("Unverified account cleanup failed: user %s (%s)", user_id, type(exc).__name__)
            succeeded = False
    return succeeded


async def cleanup_loop() -> None:
    """앱이 떠 있는 동안 정리 작업을 주기적으로 실행하는 함수 (main.py의 lifespan이 실행)"""

    # 여러 인스턴스가 동시에 실행해도 같은 row를 지울 뿐이라 별도 잠금 없음
    while True:
        expired = await delete_expired(_session_factory)
        unverified = await delete_unverified_accounts(_session_factory)
        succeeded = expired and unverified
        await asyncio.sleep(INTERVAL_SECONDS if succeeded else RETRY_SECONDS)
