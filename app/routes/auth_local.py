"""이메일·비밀번호(local) 계정의 가입·로그인·로그아웃 라우트 (F2, F3, F6)"""
import os

from fastapi import APIRouter, BackgroundTasks, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.email import send_verification_email
from app.models import AuthIdentity, User
from app.refresh import issue_refresh, revoke_session
from app.routes.auth_email import consume_verification, invalid_verification_token, issue_verification
from app.security.events import log_event
from app.security.hashing import hash_password_async, verify_password_async
from app.security.mail_limits import limit_mail_ip, limit_mail_request
from app.security.middleware import limiter, login_limit
from app.security.password_policy import check_password
from app.tokens import issue_access

router = APIRouter(prefix="/auth", tags=["auth"])

# refresh token 쿠키 이름과 경로
# path=/auth: 같은 주소의 다른 API(/api 등)에는 보내지 않음
REFRESH_COOKIE = "refresh_token"
REFRESH_COOKIE_PATH = "/auth"


def _cookie_secure() -> bool:
    """쿠키에 Secure 속성을 붙일지 env COOKIE_SECURE로 정하는 함수"""

    # 기본 True(HTTPS에서만 전송), COOKIE_SECURE=false는 로컬 http 개발에서만 사용 (#28 P1)
    return os.environ.get("COOKIE_SECURE", "true").lower() != "false"


def _delete_refresh_cookie(response: Response, path: str) -> None:
    """지정한 경로의 refresh 쿠키를 지우기 위한 함수 (설정 때와 같은 path여야 지워짐)"""
    response.delete_cookie(REFRESH_COOKIE, path=path)


def _set_refresh_cookie(response: Response, raw_refresh: str) -> None:
    """refresh token을 httpOnly 쿠키로 응답에 싣기 위한 함수"""

    # v1.3.0까지 path=/로 발급한 쿠키 삭제
    # 남겨 두면 두 쿠키가 함께 오고 서버는 뒤에 온 옛 토큰을 읽음 → 재사용으로 판단해 세션이 끊김
    _delete_refresh_cookie(response, "/")

    # httponly: JS로 읽을 수 없음 → XSS로 심어진 스크립트가 refresh를 훔치지 못함 (body에도 싣지 않음)
    # secure: HTTPS 연결에서만 전송 → 네트워크 도청 방지
    # samesite="lax": 다른 사이트에서 시작된 POST에는 쿠키를 안 보냄 → CSRF 방지
    #   CSRF: 로그인된 사용자의 브라우저가 공격자 사이트 때문에 이 서비스로 요청을 보내게 하는 공격
    #   쿠키를 읽는 token/refresh·logout은 둘 다 POST
    response.set_cookie(
        key=REFRESH_COOKIE,
        value=raw_refresh,
        httponly=True,
        secure=_cookie_secure(),
        samesite="lax",
        path=REFRESH_COOKIE_PATH,
    )


# 가입 요청 body (Pydantic 모델: 타입·제약 검증, 실패 시 FastAPI가 422 응답)
class SignupIn(BaseModel):
    # 입력 검증 (#29): username 3~64자, 유효한 email 형식, 비밀번호 8~128자
    # username pattern ^[^@]+$: '@' 금지 → 로그인 identifier에서 email과 username을 '@'로 구분 가능
    username: str = Field(min_length=3, max_length=64, pattern=r"^[^@]+$")
    # EmailStr: email-validator로 형식 검증 (도메인 부분은 소문자로 정규화)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


# 로그인 요청 body
class LoginIn(BaseModel):
    # identifier = username 또는 email — 비어 있지 않은 일반 str로 둠
    identifier: str = Field(min_length=1)
    password: str = Field(min_length=1)
    # 선택: 인증 메일 링크의 토큰 → 비밀번호가 맞으면 이메일 인증과 로그인을 함께 처리
    verification_token: str | None = None


# 로그아웃 요청 body
class LogoutIn(BaseModel):
    # 선택: refresh는 보통 httpOnly 쿠키로 옴, body는 대체 경로
    refresh_token: str | None = None


# POST /auth/signup
@router.post("/signup", status_code=status.HTTP_201_CREATED, dependencies=[Depends(limit_mail_ip)])
async def signup(
    body: SignupIn, background_tasks: BackgroundTasks, session: AsyncSession = Depends(get_session)
):
    """email·username·비밀번호로 local 계정을 만드는 가입 엔드포인트"""

    # 1) 중복 사전 확인 (email 또는 username)
    #    409 자체가 "이 email/username은 가입돼 있음"을 알려 줌 → 가입 화면 특성상 감수하는 정보 노출
    #    email과 username이 서로 다른 계정과 겹치면 2 row → 하나만 있어도 충분하므로 limit(1)
    existing = await session.scalar(
        select(User.id).where((User.email == body.email) | (User.username == body.username)).limit(1)
    )
    if existing is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "email or username already registered")
    await session.rollback()  # 유출 조회와 해싱을 하는 동안 DB 연결을 잡지 않음

    # 2) 유출됐거나 아이디·이메일이 들어간 비밀번호면 422
    await check_password(body.password, body.username, body.email)
    # 정책 확인 뒤에 셈 → 거부된 비밀번호를 바꿔 가며 다시 시도해도 주소 한도에 걸리지 않음
    limit_mail_request("signup", body.email)

    # 3) user + local identity + 인증 토큰을 한 txn으로 저장
    user = User(
        email=body.email,
        username=body.username,
        password_hash=await hash_password_async(body.password),
        email_verification_required=True,
    )
    session.add(user)
    try:
        await session.flush()  # txn을 끝내지 않고 INSERT만 보내 user.id를 받음
        session.add(
            # local identity의 provider_uid = 가입 email
            AuthIdentity(user_id=user.id, provider="local", provider_uid=body.email)
        )
        token = issue_verification(session, user.id)
        await session.commit()
    except IntegrityError:
        # 같은 email/username으로 동시에 가입한 요청과의 race에서 짐 (1번 확인은 둘 다 통과했지만
        # DB unique 제약이 나중 INSERT를 거절) → rollback 후 409
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "email or username already registered")

    # 4) 인증 메일은 응답을 보낸 뒤 발송 (BackgroundTasks: 응답 후 실행할 작업 등록 → 메일 지연이 응답을 막지 않음)
    background_tasks.add_task(send_verification_email, body.email, token)
    return {"id": user.id, "email": user.email, "username": user.username}


def user_by_identifier(identifier: str):
    """로그인 identifier(email 또는 username)로 사용자를 찾는 SELECT 문을 만드는 함수"""

    # '@'가 있으면 email, 없으면 username 컬럼으로 조회 (username엔 '@'가 금지라 겹치지 않음)
    # SELECT 문을 실행하지 않고 돌려줌 → 호출자가 .with_only_columns() 등을 덧붙일 수 있음
    column = User.email if "@" in identifier else User.username
    return select(User).where(column == identifier)


# POST /auth/login
@router.post("/login")
@limiter.limit(login_limit)  # brute-force 방어 (F12), slowapi가 request 인자를 요구
async def login(
    request: Request,
    body: LoginIn,
    response: Response,
    session: AsyncSession = Depends(get_session),
):
    """email 또는 username과 비밀번호로 로그인해 access token과 refresh token을 받는 엔드포인트"""


    # 1) 비밀번호 해시 조회 — 계산하는 동안 DB 연결과 lock을 잡지 않음
    account = (
        await session.execute(
            user_by_identifier(body.identifier).with_only_columns(User.id, User.password_hash)
        )
    ).first()
    await session.rollback()

    # 2) 비밀번호 확인 후 사용자 조회 + 공유 row lock (FOR SHARE)
    #    이 lock을 지우면 안 됨: 비밀번호 재설정이 비밀번호를 바꾸기 전에 이 로그인의 refresh 발급을 끝내기 위함
    #    → 재설정의 UPDATE(users row lock)와 직렬화 → 옛 비밀번호로 막 로그인한 세션이 재설정 뒤에 살아남지 않음
    #    password_hash 조건: 확인하는 사이 재설정이 먼저 끝났으면 0 row → 로그인 거부
    user = None
    if account and account.password_hash and await verify_password_async(body.password, account.password_hash):
        # 메일 토큰이 있으면 먼저 인증 처리 (자체 commit → 아래 lock과 겹치지 않음)
        if body.verification_token:
            await consume_verification(session, body.verification_token, account.id)
        user = await session.scalar(
            select(User)
            .where(User.id == account.id, User.password_hash == account.password_hash)
            .with_for_update(read=True)
        )

    #    user enumeration이란: 응답 차이로 "이 계정이 존재하는지"를 알아내는 것 (공격 대상 목록 수집에 쓰임)
    #    → 없는 사용자와 틀린 비밀번호에 같은 401을 줌
    if user is None:
        log_event("login_failed", request, account.id if account else None)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")

    # 3) 이메일 인증 확인 — 비밀번호가 맞은 뒤에만 알려 줌 → 비밀번호를 모르면 인증 여부를 알 수 없음
    if user.email_verified_at is None:
        if body.verification_token:
            # 로그인만 성공시키면 화면이 인증된 것으로 잘못 표시하므로 모든 미인증 계정에 400
            raise invalid_verification_token()
        if user.email_verification_required:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                {"code": "email_not_verified", "message": "email verification required"},
            )

    # 4) 토큰 발급: access(JWT, DB 저장 없음) + refresh(새 chain, INSERT + commit → FOR SHARE lock 해제)
    #    refresh는 httpOnly 쿠키로만 전달
    access = issue_access(user)
    refresh = await issue_refresh(session, user.id)
    _set_refresh_cookie(response, refresh)
    return {"access_token": access}


# POST /auth/logout
@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    response: Response,
    body: LogoutIn = LogoutIn(),
    refresh_cookie: str | None = Cookie(default=None, alias=REFRESH_COOKIE),
    session: AsyncSession = Depends(get_session),
):
    """현재 로그인의 refresh token을 모두 revoke하고 refresh 쿠키를 지우는 로그아웃 엔드포인트"""

    # 우선순위: 쿠키 > body (token/refresh는 반대로 body > 쿠키)
    # 토큰이 없음·모름·이미 revoke됨이어도 항상 204 (enumeration 방지) (#28 P1)
    # access token은 revoke할 수 없음 → 만료(최대 15분)까지는 계속 유효
    presented = refresh_cookie or body.refresh_token
    if presented:
        reused_by = await revoke_session(session, presented)
        if reused_by is not None:
            log_event("refresh_reuse", request, reused_by)
    # Set-Cookie로 만료된 빈 쿠키를 보내 브라우저 쿠키 삭제 ('/'는 v1.3.0까지의 쿠키)
    for path in (REFRESH_COOKIE_PATH, "/"):
        _delete_refresh_cookie(response, path)
