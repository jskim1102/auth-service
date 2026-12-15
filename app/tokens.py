"""access token(JWT)을 발급·검증하는 파일 (F4, audit #3)"""
import base64
import hashlib
import json
import os
import time
from functools import lru_cache

import jwt
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from jwt.algorithms import RSAAlgorithm

# RS256: RSA 개인키로 서명, 공개키로 검증하는 비대칭 방식
# - 서명은 이 서비스만(개인키), 검증은 어떤 host든(공개키) 가능 → host에 비밀을 나눠 줄 필요 없음
# - HS256(공유 비밀키)이면 검증하는 쪽도 토큰을 위조할 수 있게 됨
ALGORITHM = "RS256"

# 초 — env와 상관없는 절대 상한 (audit #3)
# access token은 DB 조회 없이 서명만으로 검증 → 만료 전 개별 revoke 불가, 그래서 수명을 짧게 고정
MAX_ACCESS_TTL = 900


class TokenError(Exception):
    """토큰 검증 실패(변조·만료·다른 키로 서명)를 호출자에게 알리기 위한 예외"""


# lru_cache: 프로세스당 한 번만 읽음 → 키 파일을 바꾸면 재시작해야 반영
@lru_cache
def _private_key() -> str:
    """서명용 RSA 개인키 PEM을 파일에서 한 번 읽어 캐시하는 함수"""
    with open(os.environ["JWT_PRIVATE_KEY_PATH"], "r") as f:
        return f.read()


@lru_cache
def _public_key() -> str:
    """검증용 RSA 공개키 PEM을 파일에서 한 번 읽어 캐시하는 함수"""
    with open(os.environ["JWT_PUBLIC_KEY_PATH"], "r") as f:
        return f.read()


def _access_ttl() -> int:
    """access token 수명(초)을 env ACCESS_TTL에서 읽되 900초를 넘지 않게 자르는 함수"""
    return min(int(os.environ.get("ACCESS_TTL", MAX_ACCESS_TTL)), MAX_ACCESS_TTL)


@lru_cache
def public_jwk() -> dict:
    """RS256 공개키를 JWK 형식(kty/n/e + kid)으로 만들어 돌려주는 함수"""

    # JWK: 키를 JSON으로 표현한 형식, JWKS = JWK 목록
    pubkey = load_pem_public_key(_public_key().encode())
    jwk = json.loads(RSAAlgorithm.to_jwk(pubkey))  # 공개 성분만: kty, n, e

    # kid(key id): 토큰 header에 적어 "어느 키로 서명했는지" 알려 주는 값, 키를 교체(rotation)할 때 필요
    # RFC 7638 thumbprint: 정해진 순서의 {e,kty,n} JSON을 sha256 → 같은 키면 항상 같은 kid (결정적)
    canonical = json.dumps(
        {"e": jwk["e"], "kty": jwk["kty"], "n": jwk["n"]},
        separators=(",", ":"),
        sort_keys=True,
    )
    kid = base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).decode().rstrip("=")
    return {"kty": jwk["kty"], "n": jwk["n"], "e": jwk["e"], "use": "sig", "alg": ALGORITHM, "kid": kid}


def _kid() -> str:
    """토큰 header에 넣을 현재 키의 kid를 꺼내는 함수"""
    return public_jwk()["kid"]


def issue_access(user) -> str:
    """로그인한 사용자에게 줄 access token(RS256 JWT)을 서명해 만드는 함수"""

    # user는 .id·.email·.email_verified_at만 읽음 → DB에 없는 임시 User 객체도 가능 (oauth exchange)
    # JWT의 claim은 누구나 읽을 수 있음 (서명은 위조·변조만 막음) → 비밀 정보는 넣지 않음
    now = int(time.time())
    email = getattr(user, "email", None)  # SNS id-only면 None
    claims = {
        "sub": str(user.id),  # 사용자 id (문자열)
        "email": email,
        # 발급 시점의 값 → 로그인한 상태에서 인증을 마쳤으면 갱신하거나 다시 로그인해야 True가 됨
        "email_verified": bool(email and getattr(user, "email_verified_at", None)),
        "iat": now,  # 발급 시각 (UNIX 초)
        "exp": now + _access_ttl(),  # 만료 시각 (UNIX 초)
    }

    # header에 kid를 넣어 host가 JWKS에서 맞는 키를 고를 수 있게 함 (note1)
    return jwt.encode(claims, _private_key(), algorithm=ALGORITHM, headers={"kid": _kid()})


def verify_access(token: str) -> dict:
    """access token의 서명·만료를 검증하고 claim dict를 돌려주는 함수"""

    # algorithms=["RS256"] 고정: 공격자가 header의 alg를 none이나 HS256으로 바꿔
    #   공개키를 HMAC 비밀처럼 쓰게 만드는 alg confusion 공격을 막음
    # exp(만료)는 PyJWT가 기본으로 검사
    try:
        return jwt.decode(token, _public_key(), algorithms=[ALGORITHM])
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc)) from exc
