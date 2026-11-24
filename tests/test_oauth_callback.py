"""phase6.ckpt1 ← F8 — GET /auth/oauth/{provider}/callback.

Validates (atomically consumes) the state, exchanges the code with the PKCE
verifier (provider HTTP mocked), trusts only an email_verified profile, finds the
user by (provider, provider_uid) else auto-provisions (null username/password) and
links auth_identities, issues tokens, sets the refresh httpOnly cookie, and
redirects to a WHITELISTED host URL carrying a short-lived single-use one-time
code (raw tokens never in the URL).

NEGATIVE: redirect not in ALLOWED_REDIRECT_URIS → 400, no token. email_verified
false → no provision/link → error.
"""
import asyncio
import hashlib
import secrets
import urllib.parse as up
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.oauth.providers as providers
from app.db import get_session, make_engine
from app.models import AuthIdentity, OAuthCode, OAuthState, RefreshToken, User
from app.routes import auth_email, auth_local, auth_reset, auth_token
from app.routes.oauth import BROWSER_COOKIE, _consume_state, router
from tests.test_migration import _async_test_url

WHITELISTED = "http://localhost:5176/auth/callback"
BROWSER_NONCE = secrets.token_urlsafe(32)


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


@pytest.fixture(autouse=True)
def _redirect_base(monkeypatch):
    # Pin ALL redirect env the tests assume — never inherit the live .env, which
    # legitimately changes for deployment (e.g. a cloudflare tunnel / public IP).
    # is_allowed_redirect reads ALLOWED_REDIRECT_URIS via lru-cached get_settings,
    # so set it + CORS_ORIGINS to the localhost base AND clear the cache (#23).
    monkeypatch.setenv("OAUTH_REDIRECT_BASE", "http://localhost:5176")
    monkeypatch.setenv("ALLOWED_REDIRECT_URIS", "http://localhost:5176/auth/callback")
    monkeypatch.setenv("CORS_ORIGINS", "http://localhost:5176")
    from app.config import get_settings
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()  # don't leak the pinned Settings to other tests


@pytest_asyncio.fixture
async def factory():
    engine = make_engine(_async_test_url())
    sf = async_sessionmaker(engine, expire_on_commit=False)
    yield sf
    await engine.dispose()


class _FakeResp:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


class _FakeAsyncClient:
    """Stand-in for httpx.AsyncClient that returns canned provider-shaped payloads.

    Mocks ONLY the transport — the real exchange_code / fetch_userinfo (incl. the
    per-provider normalization) run against these REAL-shaped responses, so a
    normalization bug can't hide behind a pre-normalized mock.
    """
    _token = {"access_token": "provider-access-token"}
    # Default: REAL Google OIDC userinfo shape (sub, not provider_uid).
    userinfo = {"sub": "ext-123", "email": "sns@e.com", "email_verified": True}

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, **kwargs):  # token exchange
        return _FakeResp(self._token)

    async def get(self, url, **kwargs):  # userinfo
        return _FakeResp(_FakeAsyncClient.userinfo)


@pytest.fixture(autouse=True)
def _mock_provider(monkeypatch):
    """Mock the HTTP TRANSPORT (httpx) only — real normalization runs.

    Tests set `_mock_provider["userinfo"]` to a REAL provider payload shape to
    flip email_verified / provider_uid / provider.
    """
    _FakeAsyncClient.userinfo = {"sub": "ext-123", "email": "sns@e.com", "email_verified": True}
    monkeypatch.setattr(providers.httpx, "AsyncClient", _FakeAsyncClient)

    class _State:
        def __setitem__(self, key, value):
            if key == "userinfo":
                _FakeAsyncClient.userinfo = value

    return _State()


@pytest_asyncio.fixture
async def client(factory):
    app = FastAPI()
    app.include_router(router)
    for routes in (auth_email, auth_local, auth_reset, auth_token):
        app.include_router(routes.router)

    async def _override_session():
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="https://test") as ac:
        yield ac


async def _seed_state(factory, provider="google", *, ttl=600, used=False, browser_nonce=BROWSER_NONCE):
    raw_state = uuid.uuid4().hex + uuid.uuid4().hex
    async with factory() as s:
        s.add(OAuthState(
            state_hash=_hash(raw_state),
            browser_hash=_hash(browser_nonce) if browser_nonce else None,
            code_verifier="verifier-xyz",
            provider=provider,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl),
            used=used,
        ))
        await s.commit()
    return raw_state


async def _cb(client, provider, raw_state, *, code="prov-code", browser_nonce=BROWSER_NONCE):
    # Drive the callback the REAL way providers do: ONLY code + state, no
    # redirect_uri (a required redirect_uri param was the #21 bug — 422 on real
    # provider callbacks).
    return await client.get(
        f"/auth/oauth/{provider}/callback",
        params={"state": raw_state, "code": code},
        headers={"Cookie": f"{BROWSER_COOKIE}={browser_nonce}"} if browser_nonce else {},
        follow_redirects=False,
    )


def _assert_only_browser_cookie_deleted(response):
    header, = response.headers.get_list("set-cookie")
    cookies = SimpleCookie(header)
    assert set(cookies) == {BROWSER_COOKIE}
    cookie = cookies[BROWSER_COOKIE]
    assert cookie.value == "" and cookie["max-age"] == "0" and cookie["path"] == "/auth/oauth"


@pytest.mark.parametrize(("stored", "sent"), [
    (BROWSER_NONCE, None), (BROWSER_NONCE, secrets.token_urlsafe(32)), (None, BROWSER_NONCE),
])
async def test_callback_requires_matching_browser_without_consuming_state(client, factory, stored, sent):
    state = await _seed_state(factory, browser_nonce=stored)
    response = await _cb(client, "google", state, browser_nonce=sent)
    assert response.status_code == 400
    async with factory() as s:
        assert (await s.scalars(select(OAuthState.used))).one() is False
        assert (await s.scalars(select(OAuthCode))).all() == []


@pytest.mark.parametrize(("sqlstate", "failures"), [("40P01", 1), ("40001", 2)])
async def test_state_consume_retries_once(factory, monkeypatch, sqlstate, failures):
    state = await _seed_state(factory)
    async with factory() as session:
        commit = session.commit
        attempts = 0

        async def commit_with_conflict():
            nonlocal attempts
            attempts += 1
            if attempts <= failures:
                conflict = Exception("transaction conflict")
                conflict.sqlstate = sqlstate
                raise DBAPIError(None, None, conflict)
            await commit()

        monkeypatch.setattr(session, "commit", commit_with_conflict)
        verifier = await _consume_state(session, _hash(state), "google", _hash(BROWSER_NONCE))
        assert attempts == 2
        assert verifier == ("verifier-xyz" if failures == 1 else None)
        assert (await session.scalars(select(OAuthState.used))).one() == (failures == 1)


@pytest.mark.asyncio
async def test_callback_auto_provisions_and_redirects_with_one_time_code(client, factory):
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code in (302, 303)
    location = resp.headers["location"]
    assert location.startswith(WHITELISTED)
    qs = up.parse_qs(up.urlparse(location).query)
    one_time = qs.get("code", [None])[0]
    assert one_time, "one-time code missing from redirect"
    # Raw tokens must NEVER appear in the redirect URL.
    assert "access_token" not in location and "refresh_token" not in location
    # #28 P1: callback mints ONLY the one-time code — it does NOT set a refresh
    # cookie and does NOT issue a refresh (exchange is the sole token/cookie issuer).
    _assert_only_browser_cookie_deleted(resp)
    # User auto-provisioned with null username/password + linked identity.
    async with factory() as s:
        user = (await s.execute(select(User).where(User.email == "sns@e.com"))).scalar_one()
        ident = (await s.execute(select(AuthIdentity).where(AuthIdentity.user_id == user.id))).scalar_one()
        code_row = (await s.execute(select(OAuthCode).where(OAuthCode.code_hash == _hash(one_time)))).scalar_one()
        refreshes = (await s.execute(select(RefreshToken).where(RefreshToken.user_id == user.id))).scalars().all()
    assert user.username is None and user.password_hash is None
    assert user.email_verified_at is not None
    assert ident.provider == "google" and ident.provider_uid == "ext-123"
    assert code_row.used is False and code_row.user_id == user.id
    assert refreshes == []  # no orphan refresh issued at callback (only exchange issues)


@pytest.mark.asyncio
async def test_callback_consumes_state_once(client, factory):
    raw_state = await _seed_state(factory, "google")
    first = await _cb(client, "google", raw_state)
    assert first.status_code in (302, 303)
    # Replaying the same state must fail (state already consumed).
    second = await _cb(client, "google", raw_state)
    assert second.status_code == 400


@pytest.mark.asyncio
async def test_callback_existing_identity_reused_not_duplicated(client, factory):
    # Pre-existing user + linked identity → callback must reuse, not create a 2nd.
    async with factory() as s:
        u = User(email="sns@e.com")
        s.add(u); await s.flush()
        s.add(AuthIdentity(user_id=u.id, provider="google", provider_uid="ext-123", email="sns@e.com"))
        await s.commit()
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code in (302, 303)
    async with factory() as s:
        users = (await s.execute(select(User).where(User.email == "sns@e.com"))).scalars().all()
        idents = (await s.execute(select(AuthIdentity).where(AuthIdentity.provider_uid == "ext-123"))).scalars().all()
    assert len(users) == 1
    assert len(idents) == 1


@pytest.mark.asyncio
async def test_callback_naver_profile_backfills_returning_id_only_user(
    client, factory, _mock_provider
):
    # A Naver account may first be provisioned without optional profile fields.
    # Later consent provides a username hint and an identity contact address.
    async with factory() as s:
        user = User(email=None, username=None, password_hash=None)
        s.add(user)
        await s.flush()
        user_id = user.id
        s.add(
            AuthIdentity(
                user_id=user_id,
                provider="naver",
                provider_uid="n-return",
                email=None,
            )
        )
        await s.commit()

    _mock_provider["userinfo"] = {
        "resultcode": "00",
        "response": {
            "id": "n-return",
            "email": "naver-user@naver.com",
            "nickname": "네이버 별명",
        },
    }
    raw_state = await _seed_state(factory, "naver")
    resp = await _cb(client, "naver", raw_state)
    assert resp.status_code == 302

    async with factory() as s:
        user = await s.get(User, user_id)
        identity = (
            await s.execute(
                select(AuthIdentity).where(
                    AuthIdentity.provider == "naver",
                    AuthIdentity.provider_uid == "n-return",
                )
            )
        ).scalar_one()
    assert user is not None
    assert user.email is None and user.email_verified_at is None
    assert user.username == "naver-user"
    assert identity.user_id == user_id
    assert identity.email == "naver-user@naver.com"


@pytest.mark.asyncio
async def test_callback_naver_nickname_avoids_numeric_only_display(
    client, factory, _mock_provider
):
    # Optional email may be denied. Preserve an available Naver profile label so
    # the account still has a recognizable username instead of a numeric fallback.
    _mock_provider["userinfo"] = {
        "resultcode": "00",
        "response": {"id": "n-label", "nickname": "네이버 별명"},
    }
    raw_state = await _seed_state(factory, "naver")
    resp = await _cb(client, "naver", raw_state)
    assert resp.status_code == 302

    async with factory() as s:
        user = (await s.execute(select(User))).scalar_one()
    assert user.email is None
    assert user.username == "네이버 별명"


@pytest.mark.parametrize(("nickname", "uid"), [("sample@example.com", "n-label"), ("taken", "n@uid")])
async def test_callback_skips_username_candidates_containing_at(client, factory, _mock_provider, nickname, uid):
    async with factory.begin() as s:
        s.add(User(username="taken"))
    _mock_provider["userinfo"] = {"resultcode": "00", "response": {"id": uid, "nickname": nickname}}
    state = await _seed_state(factory, "naver")
    assert (await _cb(client, "naver", state)).status_code == 302
    async with factory() as s:
        user_id = (await s.scalars(select(AuthIdentity.user_id))).one()
        assert (await s.get(User, user_id)).username is None


@pytest.mark.asyncio
async def test_callback_off_whitelist_success_url_400_no_token(client, factory, monkeypatch):
    # The host success URL is configured (OAUTH_REDIRECT_BASE), not client-supplied.
    # A misconfig pointing off the ALLOWED_REDIRECT_URIS whitelist → 400, no side effects.
    monkeypatch.setenv("OAUTH_REDIRECT_BASE", "http://evil.example.com")
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 400
    # Whitelist-first: no state burned, no user provisioned, no one-time code minted.
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
        codes = (await s.execute(select(OAuthCode))).scalars().all()
    assert users == [] and codes == []


@pytest.mark.asyncio
async def test_callback_unverified_email_id_only_no_email_link(client, factory, _mock_provider):
    # #26: an UNVERIFIED email is not trusted → id-only provisioning. The user is
    # created with email NULL (no email-based linking), identified by (provider,uid).
    _mock_provider["userinfo"] = {"sub": "ext-999", "email": "unv@e.com", "email_verified": False}
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 302  # id-only success, not 403
    async with factory() as s:
        user = (await s.execute(select(User))).scalar_one()
        ident = (await s.execute(select(AuthIdentity).where(AuthIdentity.provider_uid == "ext-999"))).scalar_one()
    assert user.email is None  # unverified email NOT written to the user record
    assert ident.user_id == user.id and ident.provider == "google"


@pytest.mark.asyncio
@pytest.mark.parametrize(("provider", "profile"), [
    ("google", {"sub": "contact-id", "email": "unv@e.com", "email_verified": False}),
    ("naver", {"resultcode": "00", "response": {"id": "contact-id", "email": "unv@e.com"}}),
])
async def test_callback_unverified_email_does_not_hijack_existing_account(
    client, factory, _mock_provider, provider, profile
):
    # #26 security: an unverified email matching an existing user must NOT link to it.
    async with factory() as s:
        victim = User(email="unv@e.com", username="victim", password_hash="x")
        s.add(victim); await s.flush(); victim_id = victim.id
        await s.commit()
    _mock_provider["userinfo"] = profile
    raw_state = await _seed_state(factory, provider)
    resp = await _cb(client, provider, raw_state)
    assert resp.status_code == 302
    async with factory() as s:
        ident = (await s.scalars(select(AuthIdentity))).one()
        user = await s.get(User, ident.user_id)
        assert user.email is None and user.email_verified_at is None
        assert (await s.scalars(select(OAuthCode.user_id))).one() == user.id
    assert (ident.provider, ident.provider_uid, ident.email) == (provider, "contact-id", "unv@e.com")
    assert ident.user_id != victim_id  # linked to a NEW id-only user, not the victim


@pytest.mark.asyncio
async def test_callback_unknown_state_400(client, factory):
    resp = await _cb(client, "google", "never-issued-state")
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_callback_expired_state_400(client, factory):
    raw_state = await _seed_state(factory, "google", ttl=-1)  # already expired
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_concurrent_callback_consumes_state_exactly_once(factory, _mock_provider):
    """State single-use under REAL cross-connection concurrency (pooled engine, own
    backend per request). Exactly one callback wins the state → ≤1 redirect, 0×500,
    and only ONE user is auto-provisioned (no duplicate accounts from a state race)."""
    N = 12
    raw_state = await _seed_state(factory, "google")
    engine = create_async_engine(_async_test_url(), pool_size=N + 2, max_overflow=4)
    sf = async_sessionmaker(engine, expire_on_commit=False)
    app = FastAPI()
    app.include_router(router)

    async def _override_session():
        async with sf() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            async def attempt():
                r = await ac.get(
                    "/auth/oauth/google/callback",
                    params={"state": raw_state, "code": "c", "redirect_uri": WHITELISTED},
                    headers={"Cookie": f"{BROWSER_COOKIE}={BROWSER_NONCE}"},
                    follow_redirects=False,
                )
                return r.status_code
            codes = await asyncio.gather(*[attempt() for _ in range(N)])
    finally:
        await engine.dispose()

    cnt = Counter(codes)
    assert cnt.get(500, 0) == 0, f"server error under concurrency: {dict(cnt)}"
    assert cnt.get(302, 0) == 1, f"state consumed != once (redirects): {dict(cnt)}"
    assert cnt[400] == N - 1
    # No duplicate user from a state race.
    async with factory() as s:
        users = (await s.execute(select(User).where(User.email == "sns@e.com"))).scalars().all()
    assert len(users) == 1


@pytest.mark.asyncio
async def test_callback_no_email_id_only_provisions_user(client, factory, _mock_provider):
    # #26: a profile with NO email (e.g. Kakao pre-email-review) → id-only user
    # (email NULL), identified by (provider, uid). No 403, no IntegrityError.
    _mock_provider["userinfo"] = {"sub": "ext-noemail", "email": None, "email_verified": True}
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 302
    async with factory() as s:
        user = (await s.execute(select(User))).scalar_one()
        ident = (await s.execute(select(AuthIdentity).where(AuthIdentity.provider_uid == "ext-noemail"))).scalar_one()
    assert user.email is None and user.username is None and user.password_hash is None
    assert ident.user_id == user.id


@pytest.mark.asyncio
async def test_callback_no_email_returning_user_reused_by_uid(client, factory, _mock_provider):
    # #26: a returning id-only SNS user (no email) is re-identified by (provider,uid),
    # not duplicated.
    _mock_provider["userinfo"] = {"sub": "ext-return", "email": None, "email_verified": True}
    first_state = await _seed_state(factory, "google")
    r1 = await _cb(client, "google", first_state)
    assert r1.status_code == 302
    second_state = await _seed_state(factory, "google")
    r2 = await _cb(client, "google", second_state)
    assert r2.status_code == 302
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
        idents = (await s.execute(select(AuthIdentity).where(AuthIdentity.provider_uid == "ext-return"))).scalars().all()
    assert len(users) == 1 and len(idents) == 1  # reused, not duplicated
    assert users[0].email is None and users[0].email_verified_at is None

    _mock_provider["userinfo"] = {"sub": "ext-return", "email": "return@example.com", "email_verified": True}
    state = await _seed_state(factory, "google")
    assert (await _cb(client, "google", state)).status_code == 302
    async with factory() as s:
        user = (await s.scalars(select(User))).one()
        assert user.id == users[0].id and user.email == "return@example.com"
        assert user.email_verified_at is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("source", ["local", "kakao"])
async def test_callback_existing_email_links_new_provider_no_500(client, factory, _mock_provider, source):
    verified_at = datetime.now(timezone.utc)
    async with factory() as s:
        u = User(email="sns@example.com", username="linked-user", email_verified_at=verified_at,
                 password_hash="x" if source == "local" else None)
        s.add(u)
        await s.flush()
        existing_id = u.id
        s.add(AuthIdentity(user_id=u.id, provider=source, provider_uid="existing-user"))
        await s.commit()
    _mock_provider["userinfo"] = {"sub": "ext-new", "email": "sns@example.com", "email_verified": True}
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 302
    code = up.parse_qs(up.urlparse(resp.headers["location"]).query)["code"][0]
    async with factory() as s:
        users = (await s.execute(select(User).where(User.email == "sns@example.com"))).scalars().all()
        ident = (await s.execute(select(AuthIdentity).where(AuthIdentity.provider_uid == "ext-new"))).scalar_one()
        issued_code = (await s.scalars(select(OAuthCode))).one()
    assert len(users) == 1  # no duplicate account
    assert users[0].email_verified_at == verified_at
    assert (issued_code.user_id, issued_code.code_hash) == (existing_id, _hash(code))
    assert ident.user_id == existing_id  # linked to the pre-existing user


@pytest.mark.asyncio
async def test_password_recovery_allows_google_linking(client, factory, _mock_provider, smtp_outbox, monkeypatch):
    email = "sample@example.com"
    base = "https://app.example.com"
    monkeypatch.setenv("APP_BASE_URL", base)
    _mock_provider["userinfo"] = {"sub": "google-id", "email": email, "email_verified": True}

    def mail_token(path):
        message, = smtp_outbox
        assert str(message["To"]) == email
        prefix = f"{base}/{path}?token="
        token, = [word.removeprefix(prefix) for word in message.get_content().split() if word.startswith(prefix)]
        smtp_outbox.clear()
        return token

    async def google_callback():
        authz = await client.get("/auth/oauth/google/authorize")
        assert authz.status_code == 302
        state, = up.parse_qs(up.urlparse(authz.headers["location"]).query)["state"]
        return await client.get("/auth/oauth/google/callback", params={"state": state, "code": "provider-code"})

    credentials = {"identifier": email, "password": secrets.token_urlsafe()}
    signup = await client.post("/auth/signup", json={
        "email": email, "username": "sample", "password": credentials["password"],
    })
    assert signup.status_code == 201
    user_id = signup.json()["id"]
    previous_login = await client.post("/auth/login", json=credentials)
    assert previous_login.status_code == 200
    previous_refresh = previous_login.json()["refresh_token"]
    client.cookies.clear()

    verify = await client.post("/auth/email/verify", json={"token": mail_token("verify-email")})
    assert verify.status_code == 401
    response = await google_callback()
    assert response.status_code == 302
    assert response.headers["location"] == WHITELISTED + "?error=account_exists_unverified"
    _assert_only_browser_cookie_deleted(response)
    async with factory() as s:
        user = (await s.scalars(select(User))).one()
        assert (user.id, user.email, user.username) == (user_id, email, "sample")
        assert user.email_verified_at is None
        identity = (await s.scalars(select(AuthIdentity))).one()
        assert (identity.user_id, identity.provider, identity.provider_uid) == (user_id, "local", email)
        assert (await s.scalars(select(OAuthCode))).all() == []

    request = await client.post("/auth/password/reset-request", json={"identifier": email})
    assert request.status_code == 202
    reset = await client.post("/auth/password/reset", json={
        "token": mail_token("reset"), "new_password": secrets.token_urlsafe(),
    })
    assert reset.status_code == 204
    assert (await client.post("/auth/login", json=credentials)).status_code == 401
    refresh = await client.post("/auth/token/refresh", json={"refresh_token": previous_refresh})
    assert refresh.status_code == 401

    confirmed = await google_callback()
    assert confirmed.status_code == 302
    code = up.parse_qs(up.urlparse(confirmed.headers["location"]).query)["code"][0]
    async with factory() as s:
        assert (await s.scalars(select(User.id))).one() == user_id
        linked = (await s.scalars(select(AuthIdentity).where(AuthIdentity.provider == "google"))).one()
        issued = (await s.scalars(select(OAuthCode))).one()
        assert linked.user_id == issued.user_id == user_id
        assert issued.code_hash == _hash(code)


@pytest.mark.asyncio
async def test_callback_naver_error_in_200_is_clean_4xx_not_500(client, factory, _mock_provider):
    # #20: Naver returns auth-fail/cancel as HTTP 200 + {resultcode!="00", no response}.
    # Unguarded response["id"] would KeyError → 500. Must be a clean 4xx.
    _mock_provider["userinfo"] = {"resultcode": "024", "message": "user cancelled"}
    raw_state = await _seed_state(factory, "naver")
    resp = await _cb(client, "naver", raw_state)
    assert 400 <= resp.status_code < 500
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
    assert users == []  # no provision on a provider error


@pytest.mark.asyncio
async def test_callback_email_verified_string_false_is_untrusted_id_only(client, factory, _mock_provider):
    # #20 + #26: bool("false") == True would let the string "false" pass the verified
    # gate. Explicit truthiness treats "false" as UNVERIFIED → the email is NOT trusted,
    # so id-only provisioning (user.email stays NULL, email NOT linked to x@e.com).
    _mock_provider["userinfo"] = {"sub": "ext-strfalse", "email": "x@e.com", "email_verified": "false"}
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 302  # id-only (unverified email is just not trusted)
    async with factory() as s:
        user = (await s.execute(select(User))).scalar_one()
    assert user.email is None  # the string-"false" email was NOT trusted/written


@pytest.mark.asyncio
async def test_callback_accepts_real_provider_shape_code_state_only(client, factory):
    # #21: the exact real-provider redirect — ONLY code + state, NO redirect_uri.
    # Previously required redirect_uri → 422 on every real callback. Must now 302
    # to the configured success URL with the one-time code.
    raw_state = await _seed_state(factory, "google")
    resp = await client.get(
        "/auth/oauth/google/callback",
        params={"code": "prov-code", "state": raw_state},  # no redirect_uri
        headers={"Cookie": f"{BROWSER_COOKIE}={BROWSER_NONCE}"},
        follow_redirects=False,
    )
    assert resp.status_code == 302  # NOT 422
    location = resp.headers["location"]
    assert location.startswith(WHITELISTED)
    assert "code=" in up.urlparse(location).query


@pytest.mark.asyncio
async def test_callback_provider_error_redirect_is_clean_400_not_422(client, factory):
    # #25: provider denial/cancel/invalid_scope redirects back with
    # ?error=&error_description=&state= and NO code. Must be a clean 400 with the
    # provider's message — never 422 (schema error from a required `code`).
    raw_state = await _seed_state(factory, "kakao")
    resp = await client.get(
        "/auth/oauth/kakao/callback",
        params={
            "error": "invalid_scope",
            "error_description": "Invalid scope: account_email",
            "state": raw_state,
        },  # NO code
        follow_redirects=False,
    )
    assert resp.status_code == 400  # NOT 422
    assert "account_email" in resp.json()["detail"]  # surfaces the provider message
    # No user provisioned, no one-time code minted on a provider error.
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
        codes = (await s.execute(select(OAuthCode))).scalars().all()
    assert users == [] and codes == []


@pytest.mark.asyncio
async def test_callback_missing_code_is_clean_400_not_422(client, factory):
    # A bare callback with neither code nor error (malformed) → clean 400, not 422.
    raw_state = await _seed_state(factory, "google")
    resp = await client.get(
        "/auth/oauth/google/callback",
        params={"state": raw_state},  # no code, no error
        follow_redirects=False,
    )
    assert resp.status_code == 400


# --- provider HTTP-boundary failures must be clean 400s, never 500s (F8 bug) ---
# These override the autouse _mock_provider in-body: monkeypatch runs AFTER the
# autouse fixture so the failing fake wins. Each proves an unwrapped provider error
# (status error / non-JSON body) no longer escapes the callback's ProviderError catch.


@pytest.mark.asyncio
async def test_callback_token_http_error_is_clean_400(client, factory, monkeypatch):
    # Token exchange POST raises a transport/status error → clean 400, no side effects.
    class _TokenHTTPErrorClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):  # token exchange fails
            raise httpx.HTTPError("boom")

        async def get(self, url, **kwargs):  # never reached
            return _FakeResp({"sub": "ext-x", "email": "x@e.com", "email_verified": True})

    monkeypatch.setattr(providers.httpx, "AsyncClient", _TokenHTTPErrorClient)
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 400
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
        codes = (await s.execute(select(OAuthCode))).scalars().all()
    assert users == [] and codes == []


@pytest.mark.asyncio
async def test_callback_userinfo_http_error_is_clean_400(client, factory, monkeypatch):
    # Token exchange succeeds, but the userinfo GET raises → clean 400, no side effects.
    class _UserinfoHTTPErrorClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):  # token exchange OK
            return _FakeResp({"access_token": "provider-access-token"})

        async def get(self, url, **kwargs):  # userinfo fetch fails
            raise httpx.HTTPError("boom")

    monkeypatch.setattr(providers.httpx, "AsyncClient", _UserinfoHTTPErrorClient)
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 400
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
        codes = (await s.execute(select(OAuthCode))).scalars().all()
    assert users == [] and codes == []


@pytest.mark.asyncio
async def test_callback_non_json_body_is_clean_400(client, factory, monkeypatch):
    # Token response body is not JSON (resp.json() raises ValueError) → clean 400.
    class _NonJSONResp:
        def raise_for_status(self):
            return None

        def json(self):
            raise ValueError("not json")

    class _NonJSONClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):  # token body is not JSON
            return _NonJSONResp()

        async def get(self, url, **kwargs):  # never reached
            return _FakeResp({"sub": "ext-x", "email": "x@e.com", "email_verified": True})

    monkeypatch.setattr(providers.httpx, "AsyncClient", _NonJSONClient)
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 400
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
        codes = (await s.execute(select(OAuthCode))).scalars().all()
    assert users == [] and codes == []
