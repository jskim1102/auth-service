"""로그인한 사용자의 정보를 돌려주는 라우트 (F9)"""
from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import AuthIdentity, User
from app.tokens import TokenError, verify_access

router = APIRouter(prefix="/auth", tags=["auth"])


def require_access_claims(authorization: str | None = Header(default=None)) -> dict:
    """Authorization header의 Bearer access token을 검증하고 claim을 돌려주는 FastAPI 의존성 함수"""

    # 1) header 확인 (Header(default=None)이 요청의 Authorization 값을 넣어 줌), 아래 둘 중 하나면 401
    # - not authorization: header를 안 보냄(None) 또는 빈 문자열
    # - "Bearer "로 시작 안 함: 다른 인증 방식(Basic 등)이거나 형식 오류, 뒤의 공백까지 확인함
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token")

    # 2) 앞의 "Bearer "를 잘라 내고 토큰만 남김
    # - 문자열[n:] = 앞의 n글자를 뺀 나머지, len("Bearer ") = 7
    token = authorization[len("Bearer "):]

    # 3) 토큰의 서명·만료 검증
    # - 통과 → claim dict(sub·email·email_verified·iat·exp) 반환
    # - 실패 → TokenError를 잡아 401로 바꿈, 자세한 실패 이유는 응답에 넣지 않음
    try:
        return verify_access(token)
    except TokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")


# GET /auth/me
# 의존성 주입(dependency injection)
@router.get("/me")
async def me(
    claims: dict = Depends(require_access_claims),
    session: AsyncSession = Depends(get_session),
):
    """access token 주인의 프로필과 연결된 로그인 수단 목록을 돌려주는 엔드포인트"""

    # 1) 토큰의 sub로 사용자 조회
    # - claims: require_access_claims가 검증해서 넘겨준 토큰 내용
    # - sub는 문자열("42") → users.id와 비교하려고 int로 바꿈
    user_id = int(claims["sub"])

    # - SELECT ... FROM users WHERE id = <user_id>
    # - scalar_one_or_none(): User 객체 하나, 없으면 None (id는 PK라 2줄 이상 나올 수 없음)
    user = (
        await session.execute(select(User).where(User.id == user_id))
    ).scalar_one_or_none()

    # - 토큰은 유효한데 사용자가 없음 = 발급 뒤 DB에서 삭제된 경우 등 → 401
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "user not found")

    # 2) 연결된 로그인 수단(provider) 목록 조회
    # - SELECT provider FROM auth_identities WHERE user_id = <user_id>, provider 컬럼만 가져옴
    # - scalars(): 각 줄의 첫 번째 값만 꺼냄, ("local",) → "local"
    # - all(): 전부 리스트로 받음, 없으면 빈 리스트
    providers = (
        await session.execute(
            select(AuthIdentity.provider).where(AuthIdentity.user_id == user_id)
        )
    ).scalars().all()

    # 3) 응답으로 내보낼 값만 골라 dict로 만듦 → FastAPI가 JSON으로 바꿈
    # - user 객체를 통째로 반환하지 않음 → password_hash 같은 값이 응답에 섞이지 않음
    return {
        "id": user.id,
        "email": user.email,
        "username": user.username,
        "identities": list(providers),
    }
