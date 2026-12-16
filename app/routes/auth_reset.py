"""메일로 받은 토큰으로 비밀번호를 재설정하는 라우트 (F7)"""
import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.email import send_reset_email
from app.models import PasswordReset, RefreshToken, User
from app.refresh import _is_retryable  # deadlock·serialization SQLSTATE 판정의 기준 함수 (#10)
from app.routes.auth_local import user_by_identifier
from app.security.events import log_event
from app.security.mail_limits import allow_reset_delivery, limit_mail_ip, limit_mail_request
from app.security.middleware import limiter, reset_limit
from app.security.hashing import hash_password_async
from app.security.password_policy import check_password

router = APIRouter(prefix="/auth/password", tags=["auth"])

# 재설정 토큰은 수명이 짧음, 운영에서 env로 바꿀 수 있고 기본값은 적당히
DEFAULT_RESET_TTL = 60 * 30  # 30분

# 보낼 곳이 없을 때(모르는 identifier, email 없는 SNS id-only 계정)의 일반 202 body
# option-(a), 사용자 확정: UX를 위한 작은 enumeration 감수, reset rate limit으로 완화
# (#31 — 옛 "바이트까지 똑같은 202" 기준을 대체)
_GENERIC_ACCEPTED = {"message": "If an account matches, a reset email has been sent."}


def _hash(raw: str) -> str:
    """재설정 토큰 원문을 DB 저장·조회용 sha256 hex로 바꾸는 함수 (app/refresh.py _hash와 같은 계산)"""
    return hashlib.sha256(raw.encode()).hexdigest()


def _mask_email(email: str) -> str:
    """재설정 응답 힌트용으로 email의 local part를 가리는 함수"""

    # 첫 글자 + 남은 글자 수만큼 '*', 도메인은 유지
    # sample@email.com → s*****@email.com ; a@e.com → a@e.com (local part 1글자)
    local, _, domain = email.partition("@")
    if not local:
        return email
    masked_local = local[0] + "*" * (len(local) - 1)
    return f"{masked_local}@{domain}"


def _reset_ttl() -> int:
    """재설정 토큰 수명(초)을 env RESET_TTL에서 읽는 함수, 미설정 시 30분"""
    return int(os.environ.get("RESET_TTL", DEFAULT_RESET_TTL))


# 재설정 요청 body
class ResetRequestIn(BaseModel):
    # identifier = username 또는 email (로그인과 같은 조회) — username으로 로그인하는 사람은
    # 가입 email을 기억 못 할 수 있음 (#31)
    identifier: str


# 재설정 실행 body: 메일로 받은 토큰 + 새 비밀번호 (가입과 같은 8~128자)
class ResetIn(BaseModel):
    token: str
    new_password: str = Field(min_length=8, max_length=128)


# POST /auth/password/reset-request
@router.post("/reset-request", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(limit_mail_ip)])
@limiter.limit(reset_limit)  # brute-force·스팸 방어 (F12), slowapi가 request 인자를 요구
async def reset_request(
    request: Request,
    body: ResetRequestIn,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
):
    """username 또는 email로 비밀번호 재설정 메일을 요청하는 엔드포인트"""
    limit_mail_request("reset", body.identifier)
    user = await session.scalar(user_by_identifier(body.identifier))

    # 실제 계정이고 email이 있을 때만 토큰 + 메일 + 마스킹 힌트, 아니면 _GENERIC_ACCEPTED
    if user is not None and user.email:
        # 1) 토큰 발급 → 해시만 저장 + commit
        #    이전에 발급한 재설정 토큰은 무효화하지 않음 → 만료 전이면 여러 개가 동시에 유효
        raw_token = secrets.token_urlsafe(32)
        session.add(
            PasswordReset(
                token_hash=_hash(raw_token),
                user_id=user.id,
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=_reset_ttl()),
                used=False,
            )
        )
        await session.commit()
        # 2) 원문 토큰은 응답을 보낸 뒤 메일로 발송 → 메일 서버 장애가 응답에 영향을 주지 않음
        #    수신 주소 한도를 넘었으면 메일만 생략하고 응답은 평소와 같게 함
        if allow_reset_delivery(user.email):
            background_tasks.add_task(send_reset_email, user.email, raw_token)
        return {"message": f"A reset email has been sent to {_mask_email(user.email)}."}

    return _GENERIC_ACCEPTED


# POST /auth/password/reset
@router.post("/reset", status_code=status.HTTP_204_NO_CONTENT)
async def reset(request: Request, body: ResetIn, session: AsyncSession = Depends(get_session)):
    """메일로 받은 재설정 토큰으로 새 비밀번호를 설정하는 엔드포인트"""

    usable = (
        PasswordReset.token_hash == _hash(body.token),
        PasswordReset.used.is_(False),
        PasswordReset.expires_at > func.now(),
    )
    # 쓸 수 없는 토큰이면 먼저 거부, 유출 조회와 해싱을 하는 동안에는 DB 연결을 잡지 않음
    account = (
        await session.execute(
            select(User.username, User.email)
            .join(PasswordReset, PasswordReset.user_id == User.id)
            .where(*usable)
        )
    ).first()
    await session.rollback()
    if account is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired reset token")
    # 비밀번호가 거부돼도 토큰은 소비하지 않음 → 같은 링크로 다시 시도 가능
    await check_password(body.new_password, account.username, account.email)
    password_hash = await hash_password_async(body.new_password)

    # 토큰 소비 문: 조건부 UPDATE ... RETURNING → 같은 토큰으로 동시에 와도 하나만 user_id를 받음
    consume = (
        update(PasswordReset)
        .where(*usable)
        .values(used=True)
        .returning(PasswordReset.user_id)
        # 지우면 안 됨: 기본값이면 SQLAlchemy가 RETURNING에 id를 덧붙이고, 동시 요청이 겹칠 때
        # user_id 자리에 id를 돌려줄 수 있음 → 다른 사용자의 비밀번호가 바뀜
        .execution_options(synchronize_session=False)
    )
    for attempt in range(2):  # 원래 시도 + deadlock·serialization 재시도 1회
        try:
            # session.begin(): 블록을 정상으로 빠져나가면 commit, 예외면 rollback
            # → 아래 1)~3)이 전부 반영되거나 전부 취소됨
            async with session.begin():
                # 1) 토큰 소비, 조건 불일치 → 400 (HTTPException으로 블록을 빠져나가며 rollback)
                user_id = await session.scalar(consume)
                if user_id is None:
                    raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired reset token")
                # 2) 새 비밀번호 저장 + 이메일 인증 처리
                #    email_verified_at = COALESCE(기존 값, email이 있으면 now())
                #    → 재설정 링크를 연 것 = 그 메일함 소유 증명 (v1.1.1 "재설정이 인증 처리")
                #    이 UPDATE가 users row lock을 잡음 → 진행 중인 login(FOR SHARE)과 직렬화 (auth_local.login 참고)
                await session.execute(
                    update(User).where(User.id == user_id)
                    .values(
                        password_hash=password_hash,
                        email_verified_at=func.coalesce(
                            User.email_verified_at, case((User.email.is_not(None), func.now()))
                        ),
                    )
                )
                # 3) 그 사용자의 살아 있는 refresh token 전부 revoke (재설정 뒤 세션 끊기)
                active = (RefreshToken.user_id == user_id, RefreshToken.revoked.is_(False))
                while True:
                    await session.execute(update(RefreshToken).where(*active).values(revoked=True))
                    # 이 UPDATE가 lock을 기다리는 사이 commit된 rotation이 새 토큰(successor)을 넣었을 수 있음
                    # - READ COMMITTED에서 UPDATE는 문장 시작 시점에 보이던 row만 대상으로 함
                    #   → 대기 중에 새로 insert된 successor는 이번 UPDATE에서 빠짐
                    # - 그래서 새 문장으로 남은 활성 토큰을 다시 확인하고, 없을 때까지 반복
                    if await session.scalar(select(RefreshToken.id).where(*active).limit(1)) is None:
                        break
            log_event("password_reset", request, user_id)
            return
        except DBAPIError as exc:
            # 두 번째 시도의 실패이거나 재시도 불가 에러면 그대로 올림 (500)
            if attempt or not _is_retryable(exc):
                raise
