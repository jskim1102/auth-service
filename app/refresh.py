"""refresh token 발급·교체(rotation)·재사용 감지(reuse detection)를 맡는 파일 (F4, 보안 핵심)"""
import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import RefreshToken

# refresh token은 DB에 기록되어 revoke 가능 → 수명을 길게 둠 (access token은 revoke 불가라 짧음)
DEFAULT_REFRESH_TTL = 60 * 60 * 24 * 14  # 14일

# 로그인 후 이 시간이 지나면 계속 갱신해 온 세션도 끝남 → 다시 로그인
SESSION_MAX_AGE = timedelta(days=30)

# "txn이 lock 경쟁에서 져서 abort됨, 재시도해도 안전"을 뜻하는 Postgres SQLSTATE
# 40P01 = deadlock_detected(두 작업이 서로를 기다리며 멈춰서 DB가 한쪽을 취소)
# 40001 = serialization_failure(동시에 실행된 작업끼리 충돌해서 DB가 한쪽을 취소)
_RETRYABLE_SQLSTATES = {"40P01", "40001"}


class RefreshError(Exception):
    """refresh token이 만료·미등록·재사용(이미 revoke)일 때 호출자에게 알리기 위한 예외"""


class RefreshReuseError(RefreshError):
    """살아 있는 세션의 이미 교체된 토큰이 다시 제시됐을 때의 예외 (탈취 의심)"""

    def __init__(self, user_id: int) -> None:
        super().__init__("refresh token reuse detected — chain revoked")
        self.user_id = user_id


def _hash(raw: str) -> str:
    """토큰 원문을 DB 저장·조회용 sha256 hex 문자열로 바꾸는 함수"""

    # 해시만 저장하는 이유: DB가 유출돼도 해시로는 토큰을 쓸 수 없음 (요청엔 원문이 필요)
    # salt 없는 sha256으로 충분한 이유: 토큰이 32바이트 이상 랜덤이라 추측·사전 대입 불가
    #   또 해시 값으로 바로 조회해야 해서 같은 입력 → 같은 출력이어야 함
    return hashlib.sha256(raw.encode()).hexdigest()


def _now() -> datetime:
    """만료 계산·비교에 쓸 현재 시각(UTC, timezone 포함)을 돌려주는 함수"""
    return datetime.now(timezone.utc)


def _is_retryable(exc: DBAPIError) -> bool:
    """DB 에러가 deadlock·serialization failure라서 재시도해도 되는지 판단하는 함수 (#10)"""

    # exc.orig: asyncpg 원본 예외
    return getattr(getattr(exc, "orig", None), "sqlstate", None) in _RETRYABLE_SQLSTATES


async def _revoke_chain(session: AsyncSession, chain_id) -> bool:
    """rotation family 전체를 revoke하고 만료 전 토큰이 있었는지 돌려주는 함수 (reuse detection·로그아웃)

    idempotent, 실패하면 DBAPIError (#10)
    """
    active = (RefreshToken.chain_id == chain_id, RefreshToken.revoked.is_(False))
    for attempt in range(2):  # 원래 시도 + 재시도 1회
        try:
            was_alive = False
            while True:
                expiries = await session.scalars(
                    update(RefreshToken).where(*active).values(revoked=True)
                    .returning(RefreshToken.expires_at)
                )
                was_alive = any(e > _now() for e in expiries) or was_alive
                # UPDATE가 lock을 기다리는 사이 commit된 rotation의 새 토큰은 이번 UPDATE에서 빠짐
                # → 새 문장으로 남은 활성 토큰을 다시 확인하고, 없을 때까지 반복 (auth_reset.reset과 같은 방식)
                if await session.scalar(select(RefreshToken.id).where(*active).limit(1)) is None:
                    break
            await session.commit()
            return was_alive
        except DBAPIError as exc:
            await session.rollback()
            if attempt == 0 and _is_retryable(exc):
                continue  # lock 경쟁에서 짐 — idempotent한 revoke를 한 번 더
            raise


async def issue_refresh(
    session: AsyncSession,
    user_id: int,
    *,
    chain_id=None,
    ttl_seconds: int = DEFAULT_REFRESH_TTL,
    not_after: datetime | None = None,
    commit: bool = True,
) -> str:
    """refresh token을 새로 만들어 해시를 저장하고 원문을 돌려주는 함수"""
    expires_at = _now() + timedelta(seconds=ttl_seconds)
    if not_after is not None:
        expires_at = min(expires_at, not_after)
    # secrets: 암호학적으로 안전한 난수, 32바이트 → URL-safe base64 약 43자
    raw = secrets.token_urlsafe(32)
    row = RefreshToken(
        token_hash=_hash(raw),
        user_id=user_id,
        chain_id=chain_id or uuid.uuid4(),  # 새 로그인이면 None으로 들어와 새 chain 시작
        expires_at=expires_at,
        revoked=False,
    )
    session.add(row)

    # commit=False: add만 하고 commit은 호출자가 함
    #   → rotate_refresh가 "이전 토큰 revoke + 새 토큰 insert"를 commit 한 번으로 묶음
    if commit:
        await session.commit()

    # DB엔 해시만 있어 원문을 다시 얻을 수 없음 → 호출자가 바로 응답에 실어야 함
    return raw


async def rotate_refresh(session: AsyncSession, raw_token: str) -> str:
    """refresh token을 검증하고 새 토큰으로 교체하기 위한 함수"""
    token_hash = _hash(raw_token)
   
    # 1) --------------------------------------- 조건부 revoke — 바로 commit하지 않음 -------------------------------------
    #    → 이 txn이 열려 있는 동안 이전 토큰 row의 lock이 유지됨
    #    → 동시에 같은 토큰을 재사용한 요청은 우리가 (새 토큰까지 넣고) commit할 때까지 대기
    #    → revoke + 새 토큰 insert가 하나의 원자적 단계가 됨
    #    확인과 revoke를 UPDATE 한 문장으로 합친 이유 (TOCTOU 방지)
    #    - SELECT로 확인한 뒤 UPDATE하면, 동시에 온 두 요청이 모두 SELECT를 통과해 둘 다 새 토큰을 받음
    #    - 한 문장이면 두 번째 UPDATE는 첫 txn commit까지 대기 후 WHERE를 다시 평가 → revoked=true라 0 row
    won = (
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.token_hash == token_hash, RefreshToken.revoked.is_(False))      # 해시가 같고 아직 폐기되지 않은 줄만
            .values(revoked=True)                                                               # 폐기로 바꿈
            .returning(RefreshToken.chain_id, RefreshToken.user_id, RefreshToken.expires_at)    # 바꾼 줄의 값을 바로 반환 받음
        )
    ).first()
    # -----------------------------------------------------------------------------------------------------------------


    # 2) --------------------------------------- 0 row: 토큰이 아예 없거나, 이미 revoke됨 ---------------------------------------
    #    0 row UPDATE는 lock을 잡지 않음 → reuse 확인 SELECT 전에 빈 txn을 rollback으로 정리
    # 1번에서 UPDATE로 바뀐 줄이 없을 때, 이유를 찾아내는 코드
    if won is None:
        
        # UPDATE 문으로 보낸 트랜잭션을 종료 시킴(깔끔하게 다음 작업을 진행하기 위함)
        await session.rollback()

        # chain_id, user_id 컬럼 가져오기
        existing = (
            await session.execute(
                select(RefreshToken.chain_id, RefreshToken.user_id)
                .where(RefreshToken.token_hash == token_hash)
            )
        ).first()
        
        # 토큰은 있는데 이미 revoke됨 → 재사용/탈취: chain 전체 revoke
        # - 공격자·피해자 모두 이 chain의 토큰을 잃음, 다른 로그인의 chain은 그대로 (CTO option A)
        # - 같은 토큰으로 거의 동시에 온 정상 요청 둘도 여기로 와서 chain이 revoke됨
        if existing is not None:  
            try:
                was_alive = await _revoke_chain(session, existing.chain_id)         # 체인을 revoke
            except DBAPIError:
                # 계속 실패: 이긴 txn이 이미 chain을 revoke했거나 곧 할 것
                # → 예외를 삼키고 호출자가 RefreshError → 401로 처리하게 함 (500 안 됨)
                was_alive = False
            if was_alive:
                raise RefreshReuseError(existing.user_id)
            # 로그아웃·재설정·만료로 이미 끝난 세션의 토큰
            raise RefreshError("refresh token already revoked")
        raise RefreshError("unknown refresh token")
    #-----------------------------------------------------------------------------------------------------------------


    # 3) --------------------------------- 만료 확인 — UPDATE 조건엔 만료가 없어서 만료 토큰도 여기까지 옴 ----------------------------
    # 즉, 폐기는 안 됐지만 만료됐거나 로그인한 지 30일이 지난 토큰
    chain_id, user_id, expires_at = won

    # 로그인 시각 = chain 첫 토큰의 발급 시각
    login_at = await session.scalar(
        select(func.min(RefreshToken.created_at)).where(RefreshToken.chain_id == chain_id)
    )
    session_ends_at = login_at + SESSION_MAX_AGE

    # 토큰 만료 또는 로그인 30일 경과
    if min(expires_at, session_ends_at) <= _now():
        # 소비된 토큰의 revoke를 저장한 뒤 에러 (이전 동작과 동일하게 유지)
        await session.commit()
        raise RefreshError("refresh token expired")
    #-----------------------------------------------------------------------------------------------------------------


    # 4) --------------------- 이긴 요청: 같은 chain에 새 토큰 발급 → 이전 토큰 revoke + 새 토큰 insert를 함께 commit ------------------------
    new_raw = await issue_refresh(
        session, user_id, chain_id=chain_id, not_after=session_ends_at, commit=False
    )
    await session.commit()
    return new_raw
    #-----------------------------------------------------------------------------------------------------------------


async def revoke_session(session: AsyncSession, raw_token: str) -> int | None:
    """로그아웃 시 제시된 refresh token과 같은 로그인(chain)의 토큰을 모두 revoke하는 함수 (F6)

    살아 있는 세션의 이미 교체된 토큰이면(탈취 의심) 사용자 번호, 아니면 None을 돌려줌
    """

    # 이미 교체된 토큰이어도 chain을 revoke → 토큰을 훔친 쪽이 먼저 갱신했어도 로그아웃으로 끊김
    # 다른 로그인은 chain이 달라 그대로
    # 두 번 로그아웃하거나 모르는 토큰이 와도 에러 없이 끝남 (idempotent)
    token = (
        await session.execute(
            select(RefreshToken.chain_id, RefreshToken.user_id, RefreshToken.revoked)
            .where(RefreshToken.token_hash == _hash(raw_token))
        )
    ).first()
    if token is None:
        return None
    was_alive = await _revoke_chain(session, token.chain_id)
    return token.user_id if token.revoked and was_alive else None
