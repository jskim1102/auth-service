"""메일을 보내는 API(가입·인증 재발송·재설정·아이디 찾기)의 발송 횟수를 제한하는 파일"""
import hashlib
from collections import deque
from time import monotonic

from fastapi import HTTPException, Request, status
from limits import parse_many
from slowapi.util import get_remote_address

from app.security.middleware import proxy_configured, read_limit

# 기간이 지난 키를 지우는 간격(초)
SWEEP_INTERVAL = 60


class _SlidingWindow:
    """최근 일정 시간 안의 요청을 키별로 세는 장치"""

    # slowapi의 고정 구간은 경계 앞뒤로 한도의 두 배까지 통과시킴 → 요청 시각을 보관해 직접 셈
    # 횟수는 메모리에 저장 → 재시작하면 초기화, 여러 worker·replica 간 공유 안 됨 (slowapi와 같음)
    def __init__(self, name: str, default: str):
        """env에서 한도(예: "20/hour")를 읽는 생성자"""
        value = read_limit(name, default)
        items = parse_many(value)
        if len(items) != 1:
            raise ValueError(f"{name}: only one limit is supported, got {value!r}")
        self._amount = items[0].amount
        self._seconds = items[0].get_expiry()
        self._hits: dict[bytes, deque[float]] = {}
        self._swept_at = monotonic()

    def allow(self, key: str) -> bool:
        """한도 안이면 요청을 세고 True를, 넘으면 세지 않고 False를 돌려주는 함수"""
        now = monotonic()
        if now - self._swept_at >= SWEEP_INTERVAL:
            self._swept_at = now
            self._hits = {k: hits for k, hits in self._hits.items() if hits[-1] > now - self._seconds}

        # 키는 해시로 보관 → 메모리에 주소 원문을 남기지 않고, 긴 입력도 같은 크기
        digest = hashlib.sha256(key.encode()).digest()
        hits = self._hits.get(digest, deque())
        while hits and hits[0] <= now - self._seconds:
            hits.popleft()
        if len(hits) >= self._amount:
            return False
        hits.append(now)
        self._hits[digest] = hits
        return True


_ip_window = _SlidingWindow("RATE_LIMIT_MAIL_IP", "20/hour")
# 기간이 재설정 링크 수명(RESET_TTL, 기본 30분)보다 길면, 링크는 만료됐는데 새 메일도 못 받는 시간이 생김
_address_window = _SlidingWindow("RATE_LIMIT_MAIL_ADDRESS", "10/30minute")


def _too_many() -> HTTPException:
    """slowapi 한도와 같은 모양의 429를 만드는 함수"""
    return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")


# async def: 일반 함수면 FastAPI가 다른 스레드에서 실행해 집계가 어긋날 수 있음
async def limit_mail_ip(request: Request) -> None:
    """네 API를 합쳐 IP별 요청 수를 제한하는 의존성 함수, 넘으면 429"""

    # 프록시 설정이 없으면 모든 사용자가 한 IP로 보여 서로를 막게 됨 → 적용하지 않음
    if proxy_configured() and not _ip_window.allow(get_remote_address(request)):
        raise _too_many()


def limit_mail_request(feature: str, value: str) -> None:
    """기능별로 입력한 이메일·아이디의 요청 수를 제한하는 함수, 넘으면 429"""

    # 계정이 있는지 확인하기 전에 입력값으로 셈 → 429가 계정 존재 여부를 알려 주지 않음
    # 기능별로 세는 이유: 합치면 남이 재발송을 여러 번 요청해 그 주소의 가입을 막을 수 있음
    if not _address_window.allow(f"{feature}:{value.lower()}"):
        raise _too_many()


def allow_reset_delivery(address: str) -> bool:
    """재설정 메일을 실제로 받을 주소의 한도를 확인하는 함수, 넘으면 False"""

    # 재설정은 아이디로도 요청할 수 있어, 입력값만 세면 이메일과 아이디로 두 배를 보낼 수 있음
    # 여기서 429를 주면 추측한 이메일과 아이디가 같은 계정인지 드러남 → 호출자는 메일만 생략함
    return _address_window.allow(f"reset-delivery:{address.lower()}")
