"""새 비밀번호가 유출됐거나 아이디·이메일을 포함하는지 확인하는 파일"""
import asyncio
import hashlib
import logging

import httpx
from fastapi import HTTPException, status

logger = logging.getLogger(__name__)

# 유출 조회 전체 제한 시간(초) — 가입 화면에서 기다릴 만한 상한
LOOKUP_TIMEOUT = 2

# 이보다 짧은 아이디·이메일 앞부분은 우연히 겹치기 쉬워 검사하지 않음
MIN_IDENTITY_LENGTH = 4


async def is_breached(password: str) -> bool:
    """비밀번호가 유출 목록(Have I Been Pwned)에 있는지 조회하는 함수, 조회하지 못하면 False"""

    # 비밀번호는 보내지 않음: SHA-1 앞 5자리만 보내고, 받은 목록에서 나머지 35자리를 직접 찾음
    # SHA-1은 이 API의 형식이라 쓰는 것, 저장용 해시는 argon2 (hashing.py)
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    try:
        # httpx의 timeout은 연결·읽기 단계마다 따로 적용됨 → 전체 시간은 asyncio.timeout으로 제한
        async with asyncio.timeout(LOOKUP_TIMEOUT), httpx.AsyncClient() as client:
            response = await client.get(
                f"https://api.pwnedpasswords.com/range/{digest[:5]}",
                # Add-Padding: 응답 크기로 어떤 앞자리를 조회했는지 추측하지 못하게 가짜 항목(횟수 0)을 섞음
                headers={"User-Agent": "auth-service", "Add-Padding": "true"},
            )
        response.raise_for_status()
        counts = dict(line.split(":") for line in response.text.splitlines())
        return int(counts.get(digest[5:], 0)) > 0
    except (httpx.HTTPError, TimeoutError, ValueError) as exc:
        # 외부 장애로 가입·재설정이 막히지 않게 통과시킴, 에러 메시지에 해시 앞자리가 있어 종류만 기록
        logger.warning("Breached password lookup failed (%s)", type(exc).__name__)
        return False


async def check_password(password: str, username: str | None, email: str | None) -> None:
    """가입·재설정의 새 비밀번호를 검사해 쓸 수 없으면 422로 거부하는 함수"""
    lowered = password.lower()
    for identity in (username, email and email.partition("@")[0]):
        if identity and len(identity) >= MIN_IDENTITY_LENGTH and identity.lower() in lowered:
            raise _rejected("password_contains_identity", "password must not contain username or email")
    if await is_breached(password):
        raise _rejected("password_breached", "password found in a known data breach")


def _rejected(code: str, message: str) -> HTTPException:
    """화면이 이유를 구분할 수 있게 code를 담은 422를 만드는 함수"""
    return HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, {"code": code, "message": message})
