"""앱 전체에 적용하는 보안 설정 파일 — rate limit + CORS (F12)"""
import ipaddress
import logging
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
# slowapi: rate limit 라이브러리

from app.config import get_settings

logger = logging.getLogger(__name__)

# 엔드포인트별 요청 횟수 한도, 넘으면 429 → 비밀번호 대입·메일 폭탄·계정 존재 여부 대량 조회를 늦춤
# - 형식 예: "60/minute" = IP당 분당 60회, 모듈 import 시 한 번 읽음
# - 기본값은 평소 사용·smoke test에 걸리지 않게 넉넉함 → 운영에서 env로 조임
# - reset_limit은 재설정 요청·아이디 찾기·인증 메일 재발송이 같은 한도 값을 씀, 횟수는 엔드포인트마다 따로 셈
login_limit = os.environ.get("RATE_LIMIT_LOGIN", "60/minute")
reset_limit = os.environ.get("RATE_LIMIT_RESET", "20/minute")

# 앱 전체가 공유하는 limiter, key_func = 요청을 어느 버킷으로 셀지 정하는 함수 (여기선 IP)
# - 라우트에 @limiter.limit(...)으로 붙임, 핸들러 인자에 request: Request가 있어야 동작
# - 횟수는 메모리에 저장 → 재시작하면 초기화, 여러 worker·replica 간 공유 안 됨
limiter = Limiter(key_func=get_remote_address)


def trusted_proxies() -> list[str]:
    """X-Forwarded-For를 믿을 프록시 목록을 env FORWARDED_ALLOW_IPS에서 읽고 검증하는 함수"""

    # 실제 IP 교체는 uvicorn이 같은 env로 처리함 → 여기서는 시작할 때 검증과 경고만 함
    # .env 파일이 아니라 os.environ에서 읽는 이유: uvicorn도 os.environ만 읽음
    proxies = [item.strip() for item in os.environ.get("FORWARDED_ALLOW_IPS", "").split(",") if item.strip()]
    if not proxies:
        logger.warning("FORWARDED_ALLOW_IPS is not set: clients behind a proxy share one IP")
    for proxy in proxies:
        try:
            ipaddress.ip_network(proxy)
        except ValueError as exc:
            # uvicorn은 잘못된 값을 경고 없이 무시하고, "*"면 누구나 IP를 속일 수 있음
            raise ValueError(f"FORWARDED_ALLOW_IPS: invalid IP or CIDR {proxy!r}") from exc
    return proxies


def apply_security(app: FastAPI) -> None:
    """앱에 rate limiter(+429 응답 처리)와 CORS 미들웨어를 붙이기 위한 함수"""

    # slowapi 관례대로 등록 (slowapi 기본 429 handler·SlowAPIMiddleware가 이 이름으로 찾음)
    app.state.limiter = limiter

    # "RateLimitExceeded 에러가 나면 _rate_limit_handler로 처리해라"는 등록
    app.add_exception_handler(RateLimitExceeded, _rate_limit_handler)

    # 허용 안 된 origin의 일반 요청도 핸들러까지 감, 응답에 CORS header가 없어 브라우저가 JS에 안 넘길 뿐
    # 서버가 직접 거절하는 건 허용 안 된 preflight(OPTIONS)뿐 → 접근 제어·CSRF 방어 수단이 아님
    app.add_middleware(
        CORSMiddleware,       
        allow_origins=get_settings().CORS_ORIGINS,     # 허락할 사이트 목록
        allow_credentials=True,                        # 쿠키를 실은 요청도 허락, refresh token이 쿠키라서 필요
        allow_methods=["*"],                           # GET, POST 등 모든 함수 허락
        allow_headers=["*"],                           # header 모두 허락
    )


def _rate_limit_handler(request, exc):  # noqa: ANN001
    """한도 초과(RateLimitExceeded)를 429 JSON 응답으로 바꾸기 위한 예외 처리 함수"""
    from fastapi.responses import JSONResponse

    return JSONResponse(status_code=429, content={"detail": "rate limit exceeded"})
