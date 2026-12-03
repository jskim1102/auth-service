"""phase8.ckpt2 ← F12 — ASGI app 조립 검증"""
from app.main import app

EXPECTED_ROUTES = {
    "/auth/signup",
    "/auth/email/verify",
    "/auth/email/verify/resend",
    "/auth/login",
    "/auth/logout",
    "/auth/token/refresh",
    "/auth/password/reset-request",
    "/auth/password/reset",
    "/auth/username/find",
    "/auth/oauth/{provider}/authorize",
    "/auth/oauth/{provider}/callback",
    "/auth/oauth/exchange",
    "/auth/me",
    "/auth/verify",
    "/.well-known/jwks.json",
    "/auth/health",
}


def test_all_documented_routes_registered():
    registered = {r.path for r in app.routes}
    missing = EXPECTED_ROUTES - registered
    assert not missing, f"unmounted routes: {missing}"


def test_security_middleware_applied():
    # app 조립 단계에서 CORS 미들웨어 + slowapi limiter가 연결돼 있어야 함
    mw_classes = {m.cls.__name__ for m in app.user_middleware}
    assert "CORSMiddleware" in mw_classes
    assert getattr(app.state, "limiter", None) is not None
