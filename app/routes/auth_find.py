"""가입한 이메일로 아이디(username)를 찾는 라우트"""
from fastapi import APIRouter, BackgroundTasks, Depends, Request, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.email import send_username_email
from app.models import User
from app.security.mail_limits import limit_mail_ip, limit_mail_request
from app.security.middleware import limiter, reset_limit

router = APIRouter(prefix="/auth/username", tags=["auth"])

# 모든 경우에 같은 202 body → 호출자는 그 email의 계정 존재 여부를 알 수 없음, username은 메일로만 감
_GENERIC_ACCEPTED = {
    "message": "If an account with that email exists, its username has been emailed to it."
}


# 아이디 찾기 요청 body, EmailStr이 아닌 일반 str → 형식 검증·도메인 소문자 정규화 없이 그대로 비교
class FindUsernameIn(BaseModel):
    email: str


# POST /auth/username/find
@router.post("/find", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(limit_mail_ip)])
@limiter.limit(reset_limit)  # 스팸·enumeration 방어 (F12), slowapi가 request 인자를 요구
async def find_username(
    request: Request,
    body: FindUsernameIn,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
):
    """가입 email로 아이디(username)를 메일로 받는 엔드포인트"""
    limit_mail_request("find", body.email)
    user = (
        await session.execute(select(User).where(User.email == body.email))
    ).scalar_one_or_none()

    # 실제 계정이고 username이 있을 때만 발송 (모르는 email, SNS id-only 계정은 아무것도 안 보냄)
    # 응답을 보낸 뒤 발송 → 메일 서버 장애가 응답에 영향을 주지 않음
    if user is not None and user.username:
        background_tasks.add_task(send_username_email, user.email, user.username)
    return _GENERIC_ACCEPTED
