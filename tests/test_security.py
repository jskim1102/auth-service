"""phase8.ckpt1 ← F12 — 공통 보안 설정(rate limit·CORS) 검증"""
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.security.middleware import _rate_limit_handler, apply_security, limiter, login_limit


def test_login_route_is_rate_limited_429():
    # 빡빡한 한도(2/minute)를 붙인 별도 앱 → 결정적으로 429 발생, 운영 기본값은 넉넉함
    test_limiter = Limiter(key_func=get_remote_address)
    app = FastAPI()
    app.state.limiter = test_limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_handler)

    @app.post("/auth/login")
    @test_limiter.limit("2/minute")
    async def _login(request: Request):
        """rate limit만 확인하기 위한 가짜 로그인 라우트"""
        return {"ok": True}

    client = TestClient(app)
    assert client.post("/auth/login").status_code == 200
    assert client.post("/auth/login").status_code == 200
    assert client.post("/auth/login").status_code == 429  # 한도 초과


def test_apply_security_wires_cors_and_limiter():
    # apply_security가 limiter와 CORS_ORIGINS 기반 CORS 미들웨어를 붙여야 함
    app = FastAPI()
    apply_security(app)
    assert getattr(app.state, "limiter", None) is not None
    assert "CORSMiddleware" in {m.cls.__name__ for m in app.user_middleware}


def test_cors_echoes_allowed_origin():
    # 설정된 allowlist로 적용된 CORS는 허용된 Origin을 그대로 응답 header에 돌려줌
    app = FastAPI()
    apply_security(app)

    @app.get("/ping")
    async def _ping():
        """CORS header 확인용 가짜 라우트"""
        return {"ok": True}

    client = TestClient(app)
    from app.config import get_settings
    allowed = get_settings().CORS_ORIGINS[0]
    resp = client.get("/ping", headers={"Origin": allowed})
    assert resp.headers.get("access-control-allow-origin") == allowed


def test_production_default_limits_are_generous():
    # 기본값은 리뷰어 점검·smoke test·브라우저 사용에 잘못 걸리지 않을 만큼 넉넉해야 함
    assert int(login_limit.split("/")[0]) >= 20


def test_settings_have_no_hardcoded_fallback_defaults():
    # 비밀 값 env 전용 강제: Settings의 모든 필드가 필수(기본값 없음)
    # → 키가 없으면 조용히 fallback을 쓰지 않고 로딩 시 예외 (F12)
    # (키 없음 → 예외 동작 자체는 test_config.py에서 검증)
    from app.config import Settings

    for name, field in Settings.model_fields.items():
        assert field.is_required(), f"Settings.{name} has a fallback default — F12 violation"
