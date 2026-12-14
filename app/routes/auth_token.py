"""refresh token으로 새 access token을 받는 토큰 갱신 라우트 (F5)"""
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import RefreshToken, User
from app.refresh import RefreshError, RefreshReuseError, _hash, rotate_refresh
from app.routes.auth_local import REFRESH_COOKIE, _set_refresh_cookie
from app.security.events import log_event
from app.tokens import issue_access

router = APIRouter(prefix="/auth", tags=["auth"])


# 갱신 요청 body — body 자체도, refresh_token 필드도 생략 가능 (쿠키만 쓰는 브라우저용)
class RefreshIn(BaseModel):
    refresh_token: str | None = None


# POST /auth/token/refresh
@router.post("/token/refresh")
async def token_refresh(
    request: Request,
    response: Response,
    body: RefreshIn | None = None,
    refresh_cookie: str | None = Cookie(default=None, alias=REFRESH_COOKIE),
    session: AsyncSession = Depends(get_session),
):
    """refresh token을 교체(rotation)하고 새 access token과 새 refresh token을 받는 엔드포인트"""

    # 1) 제시된 refresh 고르기 — body가 쿠키보다 우선 (사용자 확정), 한 경로만 씀, 둘 다 시도하지 않음
    #    Cookie(alias=...): 이름이 refresh_token인 쿠키 값을 주입
    presented = (body.refresh_token if body else None) or refresh_cookie
    if not presented:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "no refresh token")

    # 2) rotation (검증 + 이전 토큰 revoke + 새 토큰 발급 + commit)
    #    요청당 한 번만 호출, 사전 SELECT 없음 → 동시 rotation이 재사용 감지를 우회하지 못함 (#22)
    try:
        new_refresh = await rotate_refresh(session, presented)
    except RefreshError as exc:
        # 만료·미등록·재사용 (재사용이면 chain은 rotate_refresh 안에서 이미 revoke됨)
        if isinstance(exc, RefreshReuseError):
            log_event("refresh_reuse", request, exc.user_id)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid refresh token")

    # 3) 방금 만든 row에서 주인 사용자 조회 (rotate_refresh 시그니처를 바꾸지 않으려고 이렇게 함)
    #    새 row는 2)에서 이 세션이 commit했으므로 바로 보임
    user = (
        await session.execute(
            select(User)
            .join(RefreshToken, RefreshToken.user_id == User.id)
            .where(RefreshToken.token_hash == _hash(new_refresh))
        )
    ).scalar_one()

    # 4) 새 access token + 쿠키 갱신, refresh는 body와 쿠키에 같은 값
    access = issue_access(user)
    _set_refresh_cookie(response, new_refresh)
    return {"access_token": access, "refresh_token": new_refresh}
