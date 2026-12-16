"""다른 서비스(host)가 access token을 검증할 때 쓰는 라우트 (F10)"""
from fastapi import APIRouter, Header, HTTPException, status

from app.tokens import TokenError, public_jwk, verify_access

# prefix 없음: /.well-known/... 경로가 /auth 밖에 있어서
router = APIRouter(tags=["auth"])


# GET /.well-known/jwks.json
# host가 공개키를 받아 access token을 스스로 검증할 수 있게 함 (DB·이 서비스 호출 없이)
@router.get("/.well-known/jwks.json")
async def jwks():
    """access token 서명 검증용 공개키 목록(JWKS)을 돌려주는 엔드포인트"""

    # public_jwk()는 공개 성분만 담음 (d/p/q 등 개인키 성분 없음), 현재 키는 하나
    # 토큰 header의 kid도 같은 함수에서 나옴 → host의 키 선택이 항상 맞음
    return {"keys": [public_jwk()]}


# GET /auth/verify
# host가 직접 검증하기 어려울 때 이 서비스에 물어보는 방식
@router.get("/auth/verify")
async def verify(
    authorization: str | None = Header(default=None),
):
    """Bearer access token을 검사하고 claim(sub·email·email_verified·iat·exp)을 돌려주는 엔드포인트"""

    # Authorization: Bearer로만 받음 — ?token= query 경로는 제거됨 (#29)
    # → 토큰이 URL·access log·Referer header에 남지 않음
    # (검증 로직은 me.require_access_claims와 같음)
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "missing bearer token")
    presented = authorization[len("Bearer "):]
    try:
        return verify_access(presented)
    except TokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
