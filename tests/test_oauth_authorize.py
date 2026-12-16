"""phase6.ckpt1 ← F8 — GET /auth/oauth/{provider}/authorize 검증"""
import hashlib
import urllib.parse as up
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import OAuthState
from app.routes.oauth import BROWSER_COOKIE, router
from sqlalchemy import select
from tests.test_migration import _async_test_url


@pytest_asyncio.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    engine = make_engine(_async_test_url())
    sf = async_sessionmaker(engine, expire_on_commit=False)
    yield sf
    await engine.dispose()


@pytest_asyncio.fixture
async def client(factory):
    """oauth 라우터만 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
    app = FastAPI()
    app.include_router(router)

    async def _override_session():
        """운영 get_session 대신 테스트 DB 세션을 주는 의존성 함수"""
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture(autouse=True)
def _provider_client_ids(monkeypatch):
    """모든 테스트에서 provider client_id·scope env를 고정값으로 맞춰 두는 fixture"""
    # 비어 있지 않은 id를 넣어 URL 구성 계약(client_id 포함)을 검사할 수 있게 함
    for p in ("NAVER", "KAKAO", "GOOGLE", "GITHUB"):
        monkeypatch.setenv(f"{p}_CLIENT_ID", f"test-{p.lower()}-client-id")
    # scope를 결정적으로 고정 (실제 .env를 물려받지 않음): google/naver는 scope 있음,
    # KAKAO는 빈 값 (authorize URL에서 생략 — #27)
    monkeypatch.setenv("GOOGLE_SCOPE", "openid email profile")
    monkeypatch.setenv("NAVER_SCOPE", "name email")
    monkeypatch.setenv("KAKAO_SCOPE", "")
    monkeypatch.delenv("GITHUB_SCOPE", raising=False)  # 깃허브는 내장 기본 scope 그대로


@pytest.mark.parametrize("provider", ["naver", "kakao", "google", "github"])
@pytest.mark.asyncio
async def test_authorize_redirects_302_with_state_and_pkce(client, factory, provider):
    resp = await client.get(f"/auth/oauth/{provider}/authorize", follow_redirects=False)
    assert resp.status_code == 302
    location = resp.headers["location"]
    qs = up.parse_qs(up.urlparse(location).query)
    # 동의 URL에 CSRF state + PKCE S256 challenge가 있어야 함
    assert qs.get("state"), "state missing from consent URL"
    assert qs.get("code_challenge"), "PKCE code_challenge missing"
    assert qs.get("code_challenge_method") == ["S256"]
    assert qs.get("response_type") == ["code"]
    assert qs.get("client_id"), "client_id missing"
    # scope를 정의한 provider는 scope 있음, kakao는 빈 값 (아래 테스트에서 확인)
    if provider != "kakao":
        assert qs.get("scope"), f"scope missing from {provider} consent URL"


@pytest.mark.asyncio
async def test_authorize_google_scope_includes_email(client, factory):
    resp = await client.get("/auth/oauth/google/authorize", follow_redirects=False)
    qs = up.parse_qs(up.urlparse(resp.headers["location"]).query)
    assert "email" in qs.get("scope", [""])[0]


@pytest.mark.asyncio
async def test_authorize_github_asks_for_the_email_list_by_default(client, factory):
    resp = await client.get("/auth/oauth/github/authorize", follow_redirects=False)
    location = up.urlparse(resp.headers["location"])
    assert (location.netloc, location.path) == ("github.com", "/login/oauth/authorize")
    # user:email이 있어야 callback이 (비공개) 기본 주소를 읽을 수 있음
    assert up.parse_qs(location.query)["scope"] == ["read:user user:email"]


@pytest.mark.asyncio
async def test_authorize_naver_can_request_profile_reconsent(client, factory):
    # 네이버는 이전에 거부한 선택 프로필 항목을 기억함
    # 복구 로그인에서 email을 다시 요청하려면 문서화된 auth_type=reprompt 필요
    resp = await client.get(
        "/auth/oauth/naver/authorize",
        params={"reprompt": "true"},
        follow_redirects=False,
    )
    qs = up.parse_qs(up.urlparse(resp.headers["location"]).query)
    assert qs.get("auth_type") == ["reprompt"]

    # 평소 로그인은 재인증 — 네이버엔 계정 선택이 없어서 아이디·비밀번호를 다시 받아야 다른 계정으로 들어감
    normal = await client.get("/auth/oauth/naver/authorize", follow_redirects=False)
    normal_qs = up.parse_qs(up.urlparse(normal.headers["location"]).query)
    assert normal_qs.get("auth_type") == ["reauthenticate"]


@pytest.mark.parametrize(
    "provider, key, value",
    [
        ("google", "prompt", "select_account"),
        ("github", "prompt", "select_account"),
        ("kakao", "prompt", "login"),
        ("naver", "auth_type", "reauthenticate"),
    ],
)
@pytest.mark.asyncio
async def test_authorize_lets_user_pick_another_account(client, factory, provider, key, value):
    # 로그아웃 뒤 다시 로그인할 때 브라우저에 남은 provider 로그인(1번 계정)으로 바로 넘어가지 않게
    # 계정 선택(또는 다시 로그인)을 provider에 요청해야 함
    resp = await client.get(f"/auth/oauth/{provider}/authorize", follow_redirects=False)
    qs = up.parse_qs(up.urlparse(resp.headers["location"]).query)
    assert qs.get(key) == [value]


@pytest.mark.asyncio
async def test_authorize_kakao_omits_scope_param(client, factory):
    # #27: 빈 KAKAO_SCOPE → scope 파라미터 자체를 생략 (scope= 아님)
    # → 카카오가 invalid_scope로 거절하지 않고 앱 기본 동의 항목을 씀
    resp = await client.get("/auth/oauth/kakao/authorize", follow_redirects=False)
    assert resp.status_code == 302
    qs = up.parse_qs(up.urlparse(resp.headers["location"]).query)
    assert "scope" not in qs, "kakao authorize must omit scope when KAKAO_SCOPE is empty"
    # state + PKCE는 여전히 있음 (나머지 계약은 유지)
    assert qs.get("state") and qs.get("code_challenge")


@pytest.mark.asyncio
async def test_authorize_kakao_scope_override_included(client, factory, monkeypatch):
    # 카카오 이메일 심사 후 KAKAO_SCOPE=account_email → scope 파라미터 등장
    monkeypatch.setenv("KAKAO_SCOPE", "account_email")
    resp = await client.get("/auth/oauth/kakao/authorize", follow_redirects=False)
    qs = up.parse_qs(up.urlparse(resp.headers["location"]).query)
    assert qs.get("scope") == ["account_email"]


@pytest.mark.asyncio
@pytest.mark.parametrize("secure", [True, False])
async def test_authorize_persists_state_row(client, factory, monkeypatch, secure):
    """state row 저장 내용(해시·verifier·nonce 해시·만료)과 nonce 쿠키 속성을 COOKIE_SECURE 두 경우로 확인"""
    monkeypatch.setenv("COOKIE_SECURE", str(secure))
    monkeypatch.setenv("OAUTH_STATE_TTL", "123")
    before = datetime.now(timezone.utc)
    resp = await client.get("/auth/oauth/google/authorize", follow_redirects=False)
    assert resp.status_code == 302
    async with factory() as s:
        rows = (await s.execute(select(OAuthState))).scalars().all()
    assert len(rows) == 1
    row = rows[0]
    assert row.provider == "google"
    assert row.code_verifier  # callback용 PKCE verifier 저장
    assert row.used is False
    # state는 해시로 저장 — provider로 나간 원문은 절대 저장 안 함
    location = resp.headers["location"]
    raw_state = up.parse_qs(up.urlparse(location).query)["state"][0]
    assert row.state_hash == hashlib.sha256(raw_state.encode()).hexdigest()
    cookie = SimpleCookie(resp.headers["set-cookie"])[BROWSER_COOKIE]
    assert cookie.value and cookie.value != raw_state
    assert row.browser_hash == hashlib.sha256(cookie.value.encode()).hexdigest()
    assert cookie["httponly"] and cookie["samesite"].lower() == "lax"
    assert cookie["path"] == "/auth/oauth" and bool(cookie["secure"]) == secure
    ttl = timedelta(seconds=int(cookie["max-age"]))
    assert ttl == timedelta(seconds=123)
    assert before + ttl <= row.expires_at <= datetime.now(timezone.utc) + ttl


@pytest.mark.asyncio
async def test_authorize_unknown_provider_404(client):
    resp = await client.get("/auth/oauth/facebook/authorize", follow_redirects=False)
    assert resp.status_code == 404


# --- fetch_userinfo 정규화 (실제 provider 응답 모양 → 공통 형식) ----------
# provider별 userinfo 매핑을 고정하는 테스트들
# 원래 버그(원본 JSON을 그대로 반환)는 callback mock이 이미 정규화된 dict를 돌려줘서 숨어 있었음
# → 실제 모양으로 매핑을 직접 검사하는 것이 방어선
def test_normalize_google_userinfo():
    from app.oauth.providers import _normalize_userinfo

    out = _normalize_userinfo("google", {"sub": "g-1", "email": "a@e.com", "email_verified": True})
    assert out == {"provider_uid": "g-1", "email": "a@e.com", "email_verified": True}


def test_normalize_kakao_userinfo():
    from app.oauth.providers import _normalize_userinfo

    raw = {"id": 12345, "kakao_account": {"email": "k@e.com", "is_email_valid": True, "is_email_verified": True}}
    out = _normalize_userinfo("kakao", raw)
    assert out == {
        "provider_uid": "12345",
        "email": "k@e.com",
        "email_verified": True,
        "nickname": None,
    }

    with_nickname = {
        "id": 12345,
        "kakao_account": {"profile": {"nickname": "길동"}},
    }
    assert _normalize_userinfo("kakao", with_nickname)["nickname"] == "길동"


@pytest.mark.parametrize("flags", [
    {"is_email_valid": False, "is_email_verified": True},
    {"is_email_valid": True, "is_email_verified": False},
    {"is_email_verified": True},
    {"is_email_valid": True},
])
def test_normalize_kakao_email_needs_both_valid_and_verified(flags):
    from app.oauth.providers import _normalize_userinfo

    out = _normalize_userinfo("kakao", {"id": 12345, "kakao_account": {"email": "k@e.com", **flags}})
    assert out["email_verified"] is False


def test_normalize_naver_userinfo():
    from app.oauth.providers import _normalize_userinfo

    raw = {
        "response": {
            "id": "n-9",
            "email": "naver-user@naver.com",
            "nickname": "네이버 별명",
            "name": "네이버 이름",
        }
    }
    out = _normalize_userinfo("naver", raw)
    # 네이버는 로그인 아이디를 직접 주지 않음
    # @naver.com 연락처 이메일이면 그 local part가 가장 가까운 안정적 username 힌트
    assert out == {
        "provider_uid": "n-9",
        "email": "naver-user@naver.com",
        "email_verified": False,
        "username_hint": "naver-user",
    }


def test_normalize_naver_userinfo_uses_profile_label_without_email():
    """네이버 email이 없으면 nickname, 그것도 없으면 name을 username 힌트로 쓰는지 확인"""
    from app.oauth.providers import _normalize_userinfo

    nickname = _normalize_userinfo(
        "naver", {"response": {"id": "n-10", "nickname": "네이버 별명"}}
    )
    assert nickname["username_hint"] == "네이버 별명"

    name = _normalize_userinfo(
        "naver", {"response": {"id": "n-11", "name": "네이버 이름"}}
    )
    assert name["username_hint"] == "네이버 이름"


def test_normalize_naver_error_in_200_raises_provider_error():
    # #20: 네이버 인증 실패는 HTTP 200 + {resultcode!="00", response 없음}
    from app.oauth.providers import ProviderError, _normalize_userinfo

    with pytest.raises(ProviderError):
        _normalize_userinfo("naver", {"resultcode": "024", "message": "cancelled"})


def test_normalize_missing_uid_raises_provider_error():
    # #20: 잘못된 payload(uid 없음)는 ProviderError여야 함 — KeyError → 500이 아니라
    from app.oauth.providers import ProviderError, _normalize_userinfo

    for provider, bad in [("google", {}), ("kakao", {}), ("naver", {"response": {}})]:
        with pytest.raises(ProviderError):
            _normalize_userinfo(provider, bad)


def test_email_verified_string_false_is_untrusted():
    # #20: bool("false")==True 함정 — 명시적 참 값 판정이 문자열 "false"를 거절해야 함
    from app.oauth.providers import _normalize_userinfo

    out = _normalize_userinfo("google", {"sub": "g", "email": "a@e.com", "email_verified": "false"})
    assert out["email_verified"] is False
    out2 = _normalize_userinfo("google", {"sub": "g", "email": "a@e.com", "email_verified": "true"})
    assert out2["email_verified"] is True
