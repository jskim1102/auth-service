"""계정에 등록된 이메일 주소의 소유를 확인하는 라우트
"""
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.email import send_verification_email
from app.models import EmailVerification, User
from app.refresh import _hash, _is_retryable
from app.routes.me import require_access_claims
from app.security.mail_limits import limit_mail_ip, limit_mail_request
from app.security.middleware import limiter, reset_limit

# 기능별로 파일을 나누고, 파일마다 router에 모은 뒤 main.py에서 router를 include하여 app에 붙힘
router = APIRouter(prefix="/auth/email/verify", tags=["auth"])  # tag: API문서 장 제목

# 인증 토큰 유효 기간
VERIFICATION_TTL = timedelta(hours=24)


def issue_verification(session: AsyncSession, user_id: int) -> str:
    """이메일 인증 토큰을 만들어 해시를 session에 등록하고 원문을 돌려주는 함수"""

    # 이전에 발급한 토큰은 무효화하지 않음 → 만료 전이면 여러 개가 동시에 유효
    token = secrets.token_urlsafe(32)

    # add: 객체를 session에 등록만 함, SQL은 아직 안 나감
    # flush: INSERT 실행, rollback 가능
    # commit: flush + txn 확정, 안 하면 저장 안 됨 → 여기선 호출자가 함
    session.add(EmailVerification(
        user_id=user_id,
        token_hash=_hash(token),
        expires_at=datetime.now(timezone.utc) + VERIFICATION_TTL,
    ))
    return token


# 인증 요청 body: 메일 링크의 토큰 원문
class VerifyIn(BaseModel):
    token: str


# 재발송 요청 body
class ResendIn(BaseModel):
    email: EmailStr


# 인증 토큰 소비 + 사용자 인증 표시를 한 문장으로 (CTE = WITH 절로 만든 임시 결과)
# 1) consumed: 토큰 row를 조건부 UPDATE로 소비
#    조건: 해시 일치 + 미사용 + 미만료 + 토큰 주인 = 본인으로 확인된 사용자(:user_id)
# 2) 소비된 row가 있을 때만 users.email_verified_at 기록
#    COALESCE: 이미 인증된 시각이 있으면 유지 (첫 인증 시각 보존)
# - 한 문장이라 "토큰은 소비됐는데 인증 표시는 안 된" 중간 상태가 없음
# - 조건부 UPDATE라 같은 토큰으로 동시에 와도 하나만 성공
# - 결과: 인증된 users.id, 조건에 안 맞으면 NULL
_VERIFY = text("""
    WITH consumed AS (
        UPDATE email_verifications SET used = true
        WHERE token_hash = :token_hash AND used = false AND expires_at > now()
          AND user_id = :user_id
        RETURNING user_id
    )
    UPDATE users SET email_verified_at = COALESCE(users.email_verified_at, now())
    FROM consumed WHERE users.id = consumed.user_id
    RETURNING users.id
""")


async def consume_verification(session: AsyncSession, raw_token: str, user_id: int) -> bool:
    """인증 토큰을 소비해 그 사용자의 이메일을 인증 처리하고, 성공했는지 돌려주는 함수 (commit 포함)"""

    # 토큰 주인을 비밀번호로 확인된 본인(user_id)으로 제한하는 이유 (v1.1.1 "인증 링크는 로그인한 본인만")
    # - 인증된 계정은 SNS 로그인과 합쳐짐 → 인증은 계정 비밀번호를 아는 본인만 해야 함
    # - 예: 공격자가 피해자 이메일로 가입 → 피해자가 받은 인증 링크를 무심코 누름
    #   → 비밀번호 확인이 없다면 공격자 계정이 "인증됨"이 되고, 피해자의 SNS 로그인이 공격자 계정에 합쳐짐
    params = {"token_hash": _hash(raw_token), "user_id": user_id}
    for _ in range(2):  # 원래 시도 + 재시도 1회
        try:
            verified_id = await session.scalar(_VERIFY, params)
            await session.commit()
            return verified_id is not None  # 0 row → 토큰 조건 불일치
        except DBAPIError as exc:
            await session.rollback()
            # deadlock·serialization failure만 재시도, 그 외 DB 에러는 그대로 올림 (500)
            if not _is_retryable(exc):
                raise
    return False


def invalid_verification_token() -> HTTPException:
    """인증 토큰이 무효일 때의 400 응답을 만드는 함수"""
    return HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired verification token")


# POST /auth/email/verify — 로그인한 미인증 계정용
# 로그인이 막힌 새 계정은 /auth/login에 인증 토큰을 함께 보내 인증함
@router.post("", status_code=status.HTTP_204_NO_CONTENT)
async def verify_email(
    body: VerifyIn,
    claims: dict = Depends(require_access_claims),
    session: AsyncSession = Depends(get_session),
):
    """인증 메일의 토큰으로 로그인한 본인 계정의 이메일을 인증 처리하는 엔드포인트"""

    if not await consume_verification(session, body.token, int(claims["sub"])):
        raise invalid_verification_token()


# POST /auth/email/verify/resend
@router.post("/resend", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(limit_mail_ip)])
@limiter.limit(reset_limit)
async def resend_verification(
    request: Request,
    body: ResendIn,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
):
    """미인증 계정에 인증 메일을 다시 보내 달라고 요청하는 엔드포인트"""
    limit_mail_request("resend", body.email)

    # 1) 미인증 사용자 조회 + row lock (FOR UPDATE)
    #    같은 user row를 바꾸는 인증 txn이 진행 중이면 그 commit까지 대기 후 조건 재확인
    #    → 방금 인증된 계정에는 새 토큰을 발급하지 않음
    # with_for_update(): 줄을 읽는 동시에 Lock
    user_id = await session.scalar(
        select(User.id)
        .where(User.email == body.email, User.email_verified_at.is_(None))
        .with_for_update()
    )
    # 2) 대상이 있을 때만 토큰 발급 + commit + 메일 예약
    #    메일을 BackgroundTasks로 보내므로 대상 유무에 따른 응답 시간 차이가 작음 (enumeration 완화)
    if user_id is not None:
        token = issue_verification(session, user_id)
        await session.commit()
        background_tasks.add_task(send_verification_email, body.email, token)

    # 계정 유무·인증 여부와 상관없이 항상 같은 응답
    return {"message": "If this address needs verification, a verification email will be sent."}
