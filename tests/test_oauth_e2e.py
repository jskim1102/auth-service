"""phase6 ← F8 — OAuth end-to-end 계약 테스트 (authorize → callback → exchange)"""
import urllib.parse as up

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

import app.oauth.providers as providers
from app.db import get_session, make_engine
from app.models import AuthIdentity, OAuthCode, User
from app.routes.oauth import BROWSER_COOKIE, router
from app.tokens import verify_access
from tests.test_migration import _async_test_url

SUCCESS_URL = "http://localhost:5176/auth/callback"  # {OAUTH_REDIRECT_BASE}/auth/callback, whitelist에 있음
EMAIL = "person@example.com"

# provider별 실제 userinfo payload 모양 (각 provider userinfo endpoint가 실제로 주는 형태)
# 전송 mock이 이것을 돌려줌 → 실제 정규화 코드가 실행됨
REAL_USERINFO = {
    "google": {"sub": "g-sub-1", "email": EMAIL, "email_verified": True},
    "kakao": {"id": 778899, "kakao_account": {
        "email": EMAIL, "is_email_valid": True, "is_email_verified": True}},
    "naver": {"resultcode": "00", "message": "success",
              "response": {"id": "n-id-1", "email": EMAIL}},
}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    """모든 테스트에서 redirect·CORS·client_id env를 localhost 기준으로 고정하는 fixture"""
    # redirect 관련 env를 테스트가 확인하는 localhost 기준으로 모두 고정 — 실제 .env를 물려받지 않음
    # (배포 환경은 터널·공인 IP를 가리킬 수 있음), is_allowed_redirect는 lru_cache된 get_settings로
    # ALLOWED_REDIRECT_URIS를 읽으므로 값 설정 + 캐시 비우기 (#23)
    monkeypatch.setenv("OAUTH_REDIRECT_BASE", "http://localhost:5176")
    monkeypatch.setenv("ALLOWED_REDIRECT_URIS", "http://localhost:5176/auth/callback")
    monkeypatch.setenv("CORS_ORIGINS", "http://localhost:5176")
    for p in ("NAVER", "KAKAO", "GOOGLE"):
        monkeypatch.setenv(f"{p}_CLIENT_ID", f"test-{p.lower()}-id")
    from app.config import get_settings
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()  # 고정한 Settings가 다른 테스트로 새지 않게


def _install_transport(monkeypatch, provider):
    """httpx 전송 계층만 mock해 이 provider의 실제 userinfo 모양을 돌려주게 하기 위한 함수"""
    userinfo = REAL_USERINFO[provider]

    class _Resp:
        """가짜 httpx 응답: raise_for_status 통과, json()은 넣어 준 payload"""

        def __init__(self, payload):
            self._p = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self._p

    class _Client:
        """가짜 httpx.AsyncClient: post = 토큰 교환 응답, get = provider userinfo 응답"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):  # 토큰 교환
            return _Resp({"access_token": "prov-at", "token_type": "Bearer"})

        async def get(self, url, **kwargs):  # userinfo
            return _Resp(userinfo)

    monkeypatch.setattr(providers.httpx, "AsyncClient", _Client)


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
    async with AsyncClient(transport=transport, base_url="https://test") as ac:
        yield ac


@pytest.mark.parametrize(("provider", "expected_email"), [
    ("google", EMAIL), ("kakao", EMAIL), ("naver", None),
])
@pytest.mark.asyncio
async def test_oauth_full_round_trip_real_provider_shape(client, factory, provider, expected_email, monkeypatch):
    _install_transport(monkeypatch, provider)

    # 1) authorize → 실제 provider가 받아들일 파라미터로 302
    authz = await client.get(f"/auth/oauth/{provider}/authorize", follow_redirects=False)
    assert authz.status_code == 302
    assert client.cookies.get(BROWSER_COOKIE)
    authz_qs = up.parse_qs(up.urlparse(authz.headers["location"]).query)
    assert authz_qs["response_type"] == ["code"]
    assert authz_qs["client_id"][0]
    assert authz_qs["redirect_uri"][0].endswith(f"/auth/oauth/{provider}/callback")
    # google/naver는 scope 있음, kakao는 생략 (기본 scope가 빈 값, #27)
    if provider != "kakao":
        assert authz_qs["scope"][0]
    else:
        assert "scope" not in authz_qs
    assert authz_qs["code_challenge_method"] == ["S256"]
    real_state = authz_qs["state"][0]  # provider가 그대로 돌려줄 state

    # 3) provider가 돌려보내는 그대로 callback 호출: code + state만
    cb = await client.get(
        f"/auth/oauth/{provider}/callback",
        params={"code": "real-auth-code", "state": real_state},  # redirect_uri 없음
        follow_redirects=False,
    )
    assert cb.status_code == 302, f"{provider} callback should 302, got {cb.status_code}"
    loc = cb.headers["location"]
    assert loc.startswith(SUCCESS_URL)
    assert "access_token" not in loc and "refresh_token" not in loc  # URL에 토큰 원문 없음
    # #28 P1: callback은 refresh 쿠키를 설정하지 않음 — exchange가 유일한 발급처
    # set-cookie는 nonce 쿠키 삭제(Max-Age=0) 하나뿐
    assert not list(client.cookies)
    header, = cb.headers.get_list("set-cookie")
    assert header.startswith(BROWSER_COOKIE + "=") and "Max-Age=0" in header
    one_time = up.parse_qs(up.urlparse(loc).query)["code"][0]

    # 4) one-time code exchange → 실제 토큰 + refresh httpOnly 쿠키
    ex = await client.post("/auth/oauth/exchange", json={"code": one_time})
    assert ex.status_code == 200
    assert "httponly" in ex.headers.get("set-cookie", "").lower()  # 쿠키는 여기서 발급
    body = ex.json()
    assert list(body) == ["access_token"] and ex.cookies.get("refresh_token")
    claims = verify_access(body["access_token"])
    async with factory() as s:
        user = (await s.scalars(select(User))).one()
        identity = (await s.scalars(select(AuthIdentity))).one()
    assert claims["sub"] == str(user.id)
    assert claims["email"] == user.email == expected_email
    assert (user.email_verified_at is not None) == (expected_email is not None)
    assert user.email_verification_required is False
    assert identity.user_id == user.id and identity.provider == provider
    assert identity.email == EMAIL
    # one-time code 재사용은 실패
    reuse = await client.post("/auth/oauth/exchange", json={"code": one_time})
    assert reuse.status_code == 400


async def _provider_callback(client, provider, monkeypatch):
    """authorize → callback까지 실행하고 callback이 302로 보낸 주소(location)를 돌려주는 함수"""
    _install_transport(monkeypatch, provider)
    authz = await client.get(f"/auth/oauth/{provider}/authorize")
    assert authz.status_code == 302
    state, = up.parse_qs(up.urlparse(authz.headers["location"]).query)["state"]
    response = await client.get(f"/auth/oauth/{provider}/callback", params={"state": state, "code": "code"})
    assert response.status_code == 302
    return response.headers["location"]


@pytest.mark.parametrize("provider", ["google", "kakao"])
async def test_legacy_naver_contact_cannot_link(client, factory, monkeypatch, provider):
    """옛 네이버 계정(미인증 연락처 email)과 같은 email의 구글·카카오 로그인은 합치지 않는지 확인"""
    async with factory.begin() as s:
        legacy = User(email=EMAIL)
        s.add(legacy)
        await s.flush()
        s.add(AuthIdentity(user_id=legacy.id, provider="naver", provider_uid="legacy", email=EMAIL))

    location = await _provider_callback(client, provider, monkeypatch)
    assert location == SUCCESS_URL + "?error=account_exists_unverified"
    async with factory() as s:
        user = (await s.scalars(select(User))).one()
        assert (user.id, user.email, user.email_verified_at) == (legacy.id, EMAIL, None)
        identity = (await s.scalars(select(AuthIdentity))).one()
        assert (identity.user_id, identity.provider, identity.email) == (legacy.id, "naver", EMAIL)
        assert (await s.scalars(select(OAuthCode))).all() == []


async def test_invalid_kakao_email_does_not_link(client, factory, monkeypatch):
    """다른 카카오 계정으로 넘어가 무효가 된 email로는 같은 email의 기존 계정에 합치지 않는지 확인"""
    await _provider_callback(client, "google", monkeypatch)
    async with factory() as s:
        owner_id = (await s.scalars(select(User.id))).one()

    monkeypatch.setitem(REAL_USERINFO, "kakao", {"id": 778899, "kakao_account": {
        "email": EMAIL, "is_email_valid": False, "is_email_verified": True}})
    for _ in range(2):  # 처음 로그인과 돌아온 로그인 모두 같은 별도 계정
        await _provider_callback(client, "kakao", monkeypatch)
    async with factory() as s:
        identity = (await s.scalars(select(AuthIdentity).where(AuthIdentity.provider == "kakao"))).one()
        user = await s.get(User, identity.user_id)
        assert user.id != owner_id
        assert (user.email, user.email_verified_at) == (None, None)


@pytest.mark.parametrize(("first", "second"), [("google", "kakao"), ("kakao", "google")])
async def test_verified_providers_link_to_same_account(client, factory, monkeypatch, first, second):
    """같은 검증된 email의 구글·카카오 로그인이 순서와 상관없이 한 계정으로 합쳐지는지 확인"""
    subjects = []
    for provider in (first, second):
        location = await _provider_callback(client, provider, monkeypatch)
        code, = up.parse_qs(up.urlparse(location).query)["code"]
        exchange = await client.post("/auth/oauth/exchange", json={"code": code})
        assert exchange.status_code == 200
        subjects.append(verify_access(exchange.json()["access_token"])["sub"])
    async with factory() as s:
        user = (await s.scalars(select(User))).one()
        assert subjects == [str(user.id), str(user.id)]
        assert user.email == EMAIL and user.email_verified_at is not None
        assert set(await s.scalars(select(AuthIdentity.provider))) == {first, second}


@pytest.mark.asyncio
async def test_oauth_state_is_single_use_across_round_trip(client, monkeypatch):
    # authorize가 발급한 state는 첫 callback에서 소비됨 → 같은 state 재사용은 실패
    # (nonce 쿠키는 첫 callback이 지우므로 재사용 요청에 Cookie header로 직접 다시 넣음)
    _install_transport(monkeypatch, "google")
    authz = await client.get("/auth/oauth/google/authorize", follow_redirects=False)
    real_state = up.parse_qs(up.urlparse(authz.headers["location"]).query)["state"][0]
    nonce = client.cookies[BROWSER_COOKIE]

    first = await client.get(
        "/auth/oauth/google/callback",
        params={"code": "c1", "state": real_state}, follow_redirects=False,
    )
    assert first.status_code == 302
    replay = await client.get(
        "/auth/oauth/google/callback",
        headers={"Cookie": f"{BROWSER_COOKIE}={nonce}"},
        params={"code": "c2", "state": real_state}, follow_redirects=False,
    )
    assert replay.status_code == 400  # state 이미 소비됨


@pytest.mark.asyncio
async def test_oauth_id_only_round_trip_no_email(client, factory, monkeypatch):
    # #26 e2e: 이메일 심사 전 카카오는 {id, kakao_account:{}} (email 없음)
    # 왕복 전체가 그래도 완료돼야 함 → id-only 사용자(email NULL) + 토큰
    class _Resp:
        """가짜 httpx 응답: raise_for_status 통과, json()은 넣어 준 payload"""

        def __init__(self, p):
            self._p = p

        def raise_for_status(self):
            return None

        def json(self):
            return self._p

    class _Client:
        """가짜 httpx.AsyncClient: post = 토큰 응답, get = email 없는 카카오 userinfo"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **k):
            return _Resp({"access_token": "at"})

        async def get(self, url, **k):
            return _Resp({"id": 555111, "kakao_account": {}})  # email 없음 (심사 전)

    monkeypatch.setattr(providers.httpx, "AsyncClient", _Client)

    authz = await client.get("/auth/oauth/kakao/authorize", follow_redirects=False)
    real_state = up.parse_qs(up.urlparse(authz.headers["location"]).query)["state"][0]
    cb = await client.get(
        "/auth/oauth/kakao/callback",
        params={"code": "kc", "state": real_state}, follow_redirects=False,
    )
    assert cb.status_code == 302, "id-only (no-email) round-trip must complete"
    one_time = up.parse_qs(up.urlparse(cb.headers["location"]).query)["code"][0]
    ex = await client.post("/auth/oauth/exchange", json={"code": one_time})
    assert ex.status_code == 200 and ex.json()["access_token"]
    async with factory() as s:
        user = (await s.execute(select(User))).scalar_one()
        ident = (await s.execute(select(AuthIdentity).where(AuthIdentity.provider_uid == "555111"))).scalar_one()
    assert user.email is None  # id-only: email 없이 생성
    assert ident.user_id == user.id and ident.provider == "kakao"


@pytest.mark.asyncio
async def test_oauth_kakao_nickname_backfills_username(client, factory, monkeypatch):
    # profile_nickname 동의(KAKAO_SCOPE): userinfo에 kakao_account.profile.nickname이 오고
    # users.username에 들어감 → 운영 대시보드에서 id-only 카카오 계정을 알아볼 수 있음
    class _Resp:
        """가짜 httpx 응답: raise_for_status 통과, json()은 넣어 준 payload"""

        def __init__(self, p):
            self._p = p

        def raise_for_status(self):
            return None

        def json(self):
            return self._p

    class _Client:
        """가짜 httpx.AsyncClient: post = 토큰 응답, get = 닉네임만 있는 카카오 userinfo"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **k):
            return _Resp({"access_token": "at"})

        async def get(self, url, **k):
            return _Resp({
                "id": 666222,
                "kakao_account": {"profile": {"nickname": "홍길동"}},
            })

    monkeypatch.setattr(providers.httpx, "AsyncClient", _Client)

    authz = await client.get("/auth/oauth/kakao/authorize", follow_redirects=False)
    real_state = up.parse_qs(up.urlparse(authz.headers["location"]).query)["state"][0]
    cb = await client.get(
        "/auth/oauth/kakao/callback",
        params={"code": "kc", "state": real_state}, follow_redirects=False,
    )
    assert cb.status_code == 302
    async with factory() as s:
        user = (await s.execute(select(User))).scalar_one()
    assert user.email is None
    assert user.username == "홍길동"

    # 같은 닉네임의 두 번째 id-only 계정은 unique 제약으로 500이 나면 안 됨
    # — 대신 접미사(uid 끝 4자리)가 붙은 username을 받음
    class _Client2(_Client):
        """첫 계정과 닉네임이 같은 다른 카카오 사용자 userinfo를 돌려주는 가짜 클라이언트"""

        async def get(self, url, **k):
            return _Resp({
                "id": 777333,
                "kakao_account": {"profile": {"nickname": "홍길동"}},
            })

    monkeypatch.setattr(providers.httpx, "AsyncClient", _Client2)
    authz = await client.get("/auth/oauth/kakao/authorize", follow_redirects=False)
    real_state = up.parse_qs(up.urlparse(authz.headers["location"]).query)["state"][0]
    cb = await client.get(
        "/auth/oauth/kakao/callback",
        params={"code": "kc2", "state": real_state}, follow_redirects=False,
    )
    assert cb.status_code == 302
    async with factory() as s:
        users = (await s.execute(select(User).order_by(User.id))).scalars().all()
    assert users[1].username == "홍길동-7333"
