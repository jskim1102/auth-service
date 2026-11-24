"""phase6 ← F8 — OAuth end-to-end CONTRACT test (authorize → callback → exchange).

Drives the FULL round-trip the way a REAL provider drives it, for all three
providers, to catch any remaining request/response-shape mismatch the unit tests
miss (the class of bug behind #19/#20/#21):

  1. authorize → 302 whose params a real provider would accept (response_type,
     client_id, redirect_uri=the service callback, state, scope, S256 challenge);
     state persisted.
  2. provider HTTP is mocked at the TRANSPORT only (real token + REAL userinfo
     shapes per provider) so exchange_code/fetch_userinfo actually run.
  3. callback driven EXACTLY as the provider redirects back: ONLY ?code=&state=
     (no redirect_uri param), feeding back the REAL state authorize issued →
     302 to the success URL with a one-time code; no raw tokens in the URL;
     refresh as httpOnly cookie.
  4. exchange that one-time code → {access_token, refresh_token}; code single-use.
"""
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

SUCCESS_URL = "http://localhost:5176/auth/callback"  # {OAUTH_REDIRECT_BASE}/auth/callback, whitelisted
EMAIL = "person@example.com"

# REAL per-provider userinfo payload shapes (what each provider's userinfo endpoint
# actually returns) — the transport mock serves these so real normalization runs.
REAL_USERINFO = {
    "google": {"sub": "g-sub-1", "email": EMAIL, "email_verified": True},
    "kakao": {"id": 778899, "kakao_account": {"email": EMAIL, "is_email_verified": True}},
    "naver": {"resultcode": "00", "message": "success",
              "response": {"id": "n-id-1", "email": EMAIL}},
}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    # Pin ALL redirect env to the localhost base the test asserts — don't inherit
    # the live .env (deployment may point it at a tunnel/public IP). is_allowed_redirect
    # reads ALLOWED_REDIRECT_URIS via lru-cached get_settings, so set it + clear cache (#23).
    monkeypatch.setenv("OAUTH_REDIRECT_BASE", "http://localhost:5176")
    monkeypatch.setenv("ALLOWED_REDIRECT_URIS", "http://localhost:5176/auth/callback")
    monkeypatch.setenv("CORS_ORIGINS", "http://localhost:5176")
    for p in ("NAVER", "KAKAO", "GOOGLE"):
        monkeypatch.setenv(f"{p}_CLIENT_ID", f"test-{p.lower()}-id")
    from app.config import get_settings
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()  # don't leak the pinned Settings to other tests


def _install_transport(monkeypatch, provider):
    """Mock httpx transport only; serve this provider's REAL userinfo shape."""
    userinfo = REAL_USERINFO[provider]

    class _Resp:
        def __init__(self, payload):
            self._p = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self._p

    class _Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):  # token exchange
            return _Resp({"access_token": "prov-at", "token_type": "Bearer"})

        async def get(self, url, **kwargs):  # userinfo
            return _Resp(userinfo)

    monkeypatch.setattr(providers.httpx, "AsyncClient", _Client)


@pytest_asyncio.fixture
async def factory():
    engine = make_engine(_async_test_url())
    sf = async_sessionmaker(engine, expire_on_commit=False)
    yield sf
    await engine.dispose()


@pytest_asyncio.fixture
async def client(factory):
    app = FastAPI()
    app.include_router(router)

    async def _override_session():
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

    # 1. authorize → 302 with params a real provider accepts.
    authz = await client.get(f"/auth/oauth/{provider}/authorize", follow_redirects=False)
    assert authz.status_code == 302
    assert client.cookies.get(BROWSER_COOKIE)
    authz_qs = up.parse_qs(up.urlparse(authz.headers["location"]).query)
    assert authz_qs["response_type"] == ["code"]
    assert authz_qs["client_id"][0]
    assert authz_qs["redirect_uri"][0].endswith(f"/auth/oauth/{provider}/callback")
    # scope present for google/naver; kakao omits it (empty default scope, #27).
    if provider != "kakao":
        assert authz_qs["scope"][0]
    else:
        assert "scope" not in authz_qs
    assert authz_qs["code_challenge_method"] == ["S256"]
    real_state = authz_qs["state"][0]  # the state the provider will echo back

    # 3. callback EXACTLY as the provider redirects back: ONLY code + state.
    cb = await client.get(
        f"/auth/oauth/{provider}/callback",
        params={"code": "real-auth-code", "state": real_state},  # no redirect_uri
        follow_redirects=False,
    )
    assert cb.status_code == 302, f"{provider} callback should 302, got {cb.status_code}"
    loc = cb.headers["location"]
    assert loc.startswith(SUCCESS_URL)
    assert "access_token" not in loc and "refresh_token" not in loc  # no raw tokens in URL
    # #28 P1: callback does NOT set the refresh cookie — exchange is the sole issuer.
    assert not list(client.cookies)
    header, = cb.headers.get_list("set-cookie")
    assert header.startswith(BROWSER_COOKIE + "=") and "Max-Age=0" in header
    one_time = up.parse_qs(up.urlparse(loc).query)["code"][0]

    # 4. exchange the one-time code → real tokens + the refresh httpOnly cookie.
    ex = await client.post("/auth/oauth/exchange", json={"code": one_time})
    assert ex.status_code == 200
    assert "httponly" in ex.headers.get("set-cookie", "").lower()  # cookie issued HERE
    body = ex.json()
    assert body["access_token"] and body["refresh_token"]
    claims = verify_access(body["access_token"])
    async with factory() as s:
        user = (await s.scalars(select(User))).one()
        identity = (await s.scalars(select(AuthIdentity))).one()
    assert claims["sub"] == str(user.id)
    assert claims["email"] == user.email == expected_email
    assert (user.email_verified_at is not None) == (expected_email is not None)
    assert identity.user_id == user.id and identity.provider == provider
    assert identity.email == EMAIL
    # reuse of the one-time code fails.
    reuse = await client.post("/auth/oauth/exchange", json={"code": one_time})
    assert reuse.status_code == 400


async def _provider_callback(client, provider, monkeypatch):
    _install_transport(monkeypatch, provider)
    authz = await client.get(f"/auth/oauth/{provider}/authorize")
    assert authz.status_code == 302
    state, = up.parse_qs(up.urlparse(authz.headers["location"]).query)["state"]
    response = await client.get(f"/auth/oauth/{provider}/callback", params={"state": state, "code": "code"})
    assert response.status_code == 302
    return response.headers["location"]


@pytest.mark.parametrize("provider", ["google", "kakao"])
async def test_legacy_naver_contact_cannot_link(client, factory, monkeypatch, provider):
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


@pytest.mark.parametrize(("first", "second"), [("google", "kakao"), ("kakao", "google")])
async def test_verified_providers_link_to_same_account(client, factory, monkeypatch, first, second):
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
    # The state authorize issued is consumed by the first callback; replaying it fails.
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
    assert replay.status_code == 400  # state already consumed


@pytest.mark.asyncio
async def test_oauth_id_only_round_trip_no_email(client, factory, monkeypatch):
    # #26 e2e: Kakao pre-email-review returns {id, kakao_account:{}} (NO email).
    # Full round-trip must still complete → id-only user (email NULL) + tokens.
    class _Resp:
        def __init__(self, p):
            self._p = p

        def raise_for_status(self):
            return None

        def json(self):
            return self._p

    class _Client:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **k):
            return _Resp({"access_token": "at"})

        async def get(self, url, **k):
            return _Resp({"id": 555111, "kakao_account": {}})  # NO email (pre-review)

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
    assert user.email is None  # id-only: provisioned with NO email
    assert ident.user_id == user.id and ident.provider == "kakao"


@pytest.mark.asyncio
async def test_oauth_kakao_nickname_backfills_username(client, factory, monkeypatch):
    # profile_nickname consent (KAKAO_SCOPE): userinfo carries
    # kakao_account.profile.nickname and it lands in users.username so the
    # operator dashboard can identify id-only Kakao accounts.
    class _Resp:
        def __init__(self, p):
            self._p = p

        def raise_for_status(self):
            return None

        def json(self):
            return self._p

    class _Client:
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

    # Second id-only account with the SAME nickname must not 500 on the
    # unique constraint — it gets a suffixed username instead.
    class _Client2(_Client):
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
