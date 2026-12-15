"""phase6.ckpt1 ← F8 — GET /auth/oauth/{provider}/callback 검증"""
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
from sqlalchemy import select, text, update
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
    """state·code 원문을 sha256 hex로 바꾸는 함수 (app과 같은 계산으로 DB row를 직접 만들기 위해)"""
    return hashlib.sha256(raw.encode()).hexdigest()


@pytest.fixture(autouse=True)
def _redirect_base(monkeypatch):
    """모든 테스트에서 redirect·CORS env를 localhost 기준으로 고정하는 fixture"""
    # 테스트가 가정하는 redirect env를 모두 고정 — 배포 때 정당하게 바뀌는 실제 .env
    # (예: cloudflare 터널·공인 IP)를 절대 물려받지 않음
    # is_allowed_redirect는 lru_cache된 get_settings로 ALLOWED_REDIRECT_URIS를 읽음
    # → 그 값과 CORS_ORIGINS를 localhost 기준으로 설정하고 캐시도 비움 (#23)
    monkeypatch.setenv("OAUTH_REDIRECT_BASE", "http://localhost:5176")
    monkeypatch.setenv("ALLOWED_REDIRECT_URIS", "http://localhost:5176/auth/callback")
    monkeypatch.setenv("CORS_ORIGINS", "http://localhost:5176")
    from app.config import get_settings
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()  # 고정한 Settings가 다른 테스트로 새지 않게


@pytest_asyncio.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    engine = make_engine(_async_test_url())
    sf = async_sessionmaker(engine, expire_on_commit=False)
    yield sf
    await engine.dispose()


class _FakeResp:
    """정상 응답을 흉내 내는 가짜 httpx 응답: raise_for_status 통과, json()은 넣어 준 payload"""

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


# 전송 계층만 mock → 실제 exchange_code / fetch_userinfo(provider별 정규화 포함)가 그대로 실행됨
class _FakeAsyncClient:
    """미리 정한 provider 모양 payload를 돌려주는 httpx.AsyncClient 대역"""
    _token = {"access_token": "provider-access-token"}
    # 기본값: 실제 구글 OIDC userinfo 모양 (provider_uid가 아니라 sub)
    userinfo = {"sub": "ext-123", "email": "sns@e.com", "email_verified": True}
    # 깃허브의 두 번째 호출(/user/emails) 응답: 실제 모양의 목록, 또는 던질 예외
    emails = []
    posts = []  # 토큰 교환 호출마다의 kwargs

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, **kwargs):  # 토큰 교환
        _FakeAsyncClient.posts.append(kwargs)
        return _FakeResp(self._token)

    async def get(self, url, **kwargs):  # userinfo
        if url == providers.GITHUB_EMAILS_URL:
            if isinstance(_FakeAsyncClient.emails, Exception):
                raise _FakeAsyncClient.emails
            return _FakeResp(_FakeAsyncClient.emails)
        return _FakeResp(_FakeAsyncClient.userinfo)


@pytest.fixture(autouse=True)
def _mock_provider(monkeypatch):
    """모든 테스트에서 provider HTTP 전송(httpx)만 가짜로 바꿔 두는 fixture"""
    _FakeAsyncClient.userinfo = {"sub": "ext-123", "email": "sns@e.com", "email_verified": True}
    _FakeAsyncClient.emails = []
    _FakeAsyncClient.posts = []
    monkeypatch.setattr(providers.httpx, "AsyncClient", _FakeAsyncClient)

    class _State:
        """_mock_provider["userinfo"] = ... 대입을 _FakeAsyncClient.userinfo 변경으로 연결하는 객체"""

        def __setitem__(self, key, value):
            if key == "userinfo":
                _FakeAsyncClient.userinfo = value
            if key == "emails":
                _FakeAsyncClient.emails = value

    return _State()


@pytest_asyncio.fixture
async def client(factory):
    """oauth + 가입·인증·재설정·토큰 라우터를 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
    app = FastAPI()
    app.include_router(router)
    for routes in (auth_email, auth_local, auth_reset, auth_token):
        app.include_router(routes.router)

    async def _override_session():
        """운영 get_session 대신 테스트 DB 세션을 주는 의존성 함수"""
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="https://test") as ac:
        yield ac


async def _seed_state(factory, provider="google", *, ttl=600, used=False, browser_nonce=BROWSER_NONCE):
    """authorize를 거치지 않고 oauth_states row를 직접 만들기 위한 함수, 반환값: state 원문"""
    raw_state = uuid.uuid4().hex + uuid.uuid4().hex
    async with factory() as s:
        s.add(OAuthState(
            state_hash=_hash(raw_state),
            browser_hash=_hash(browser_nonce) if browser_nonce else None,  # NULL = 옛 migration 이전 row 흉내
            code_verifier="verifier-xyz",
            provider=provider,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl),
            used=used,
        ))
        await s.commit()
    return raw_state


async def _cb(client, provider, raw_state, *, code="prov-code", browser_nonce=BROWSER_NONCE):
    """provider가 돌려보내는 방식 그대로 callback을 호출하기 위한 함수 (nonce 쿠키 포함, redirect 따라가지 않음)"""
    # 실제 provider처럼 code + state만 보냄, redirect_uri 없음
    # (redirect_uri를 필수로 받던 것이 #21 버그 — 실제 provider callback에서 422)
    return await client.get(
        f"/auth/oauth/{provider}/callback",
        params={"state": raw_state, "code": code},
        headers={"Cookie": f"{BROWSER_COOKIE}={browser_nonce}"} if browser_nonce else {},
        follow_redirects=False,
    )


def _assert_only_browser_cookie_deleted(response):
    """응답의 Set-Cookie가 nonce 쿠키 삭제 하나뿐인지(refresh 쿠키 없음) 확인하기 위한 함수"""
    header, = response.headers.get_list("set-cookie")
    cookies = SimpleCookie(header)
    assert set(cookies) == {BROWSER_COOKIE}
    cookie = cookies[BROWSER_COOKIE]
    assert cookie.value == "" and cookie["max-age"] == "0" and cookie["path"] == "/auth/oauth"


@pytest.mark.parametrize(("stored", "sent"), [
    (BROWSER_NONCE, None), (BROWSER_NONCE, secrets.token_urlsafe(32)), (None, BROWSER_NONCE),
])
async def test_callback_requires_matching_browser_without_consuming_state(client, factory, stored, sent):
    """nonce 쿠키 없음·다른 nonce·browser_hash NULL인 state → 400이고 state는 소비되지 않는지 확인 (로그인 CSRF 방어)"""
    state = await _seed_state(factory, browser_nonce=stored)
    response = await _cb(client, "google", state, browser_nonce=sent)
    assert response.status_code == 400
    async with factory() as s:
        assert (await s.scalars(select(OAuthState.used))).one() is False
        assert (await s.scalars(select(OAuthCode))).all() == []


async def test_overlapping_state_consumes_return_verifier(factory):
    """첫 소비가 DB를 기다리는 동안 다른 소비가 먼저 끝나도 PKCE verifier를 돌려주는지 확인"""
    # test_reset의 test_overlapping_resets_change_only_the_token_owner와 같은 문제 (verifier 대신 row 번호가 반환됨)
    states = [await _seed_state(factory) for _ in range(3)]

    async def consume(state):
        """자기 연결로 state 하나를 소비하는 함수"""
        async with factory() as s:
            return await _consume_state(s, _hash(state), "google", _hash(BROWSER_NONCE))

    async with factory() as blocking:
        await blocking.execute(
            select(OAuthState).where(OAuthState.state_hash == _hash(states[0])).with_for_update()
        )
        waiting = asyncio.create_task(consume(states[0]))
        async with asyncio.timeout(5), factory() as s:
            while not await s.scalar(text("SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted)")):
                await asyncio.sleep(0.01)
        overtaking = await consume(states[1])
    assert [await waiting, overtaking, await consume(states[2])] == ["verifier-xyz"] * 3


# 1번 실패 → 재시도 성공, 2번 실패 → None이고 rollback돼 used=False
@pytest.mark.parametrize(("sqlstate", "failures"), [("40P01", 1), ("40001", 2)])
async def test_state_consume_retries_once(factory, monkeypatch, sqlstate, failures):
    """_consume_state가 재시도 가능한 commit 실패에 1회만 재시도하는지 확인"""
    state = await _seed_state(factory)
    async with factory() as session:
        commit = session.commit
        attempts = 0

        async def commit_with_conflict():
            """처음 failures번은 지정 sqlstate의 DBAPIError를 내고 그 뒤엔 진짜 commit을 하는 가짜 commit"""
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
    # 토큰 원문은 redirect URL에 절대 없어야 함
    assert "access_token" not in location and "refresh_token" not in location
    # #28 P1: callback은 one-time code만 만듦 — refresh 쿠키도 refresh 발급도 없음
    # (토큰·쿠키의 유일한 발급처는 exchange)
    _assert_only_browser_cookie_deleted(resp)
    # username/password NULL인 사용자 자동 생성 + identity 연결
    async with factory() as s:
        user = (await s.execute(select(User).where(User.email == "sns@e.com"))).scalar_one()
        ident = (await s.execute(select(AuthIdentity).where(AuthIdentity.user_id == user.id))).scalar_one()
        code_row = (await s.execute(select(OAuthCode).where(OAuthCode.code_hash == _hash(one_time)))).scalar_one()
        refreshes = (await s.execute(select(RefreshToken).where(RefreshToken.user_id == user.id))).scalars().all()
    assert user.username is None and user.password_hash is None
    assert user.email_verified_at is not None
    assert ident.provider == "google" and ident.provider_uid == "ext-123"
    assert code_row.used is False and code_row.user_id == user.id
    assert refreshes == []  # callback에서 고아 refresh 발급 없음 (exchange만 발급)


@pytest.mark.asyncio
async def test_callback_consumes_state_once(client, factory):
    raw_state = await _seed_state(factory, "google")
    first = await _cb(client, "google", raw_state)
    assert first.status_code in (302, 303)
    # 같은 state 재사용은 실패해야 함 (이미 소비됨)
    second = await _cb(client, "google", raw_state)
    assert second.status_code == 400


@pytest.mark.asyncio
async def test_callback_existing_identity_reused_not_duplicated(client, factory):
    # 이미 있는 사용자 + 연결된 identity → callback은 재사용해야 함, 두 번째를 만들면 안 됨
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
    # 네이버 계정은 처음엔 선택 프로필 항목 없이 생성될 수 있음
    # 나중에 동의하면 username 힌트와 identity 연락처 주소가 들어옴 (users.email은 계속 NULL)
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
    # 선택 항목인 email은 거부될 수 있음, 있는 네이버 프로필 이름을 살려
    # 숫자 id 대신 알아볼 수 있는 username을 갖게 함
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
    """'@'가 든 username 후보는 건너뛰는지 확인 (닉네임에 '@', 또는 닉네임은 이미 쓰이고 uid 접미사에 '@')"""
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
    # host 성공 URL은 설정(OAUTH_REDIRECT_BASE)에서 옴, 클라이언트가 주는 값이 아님
    # ALLOWED_REDIRECT_URIS whitelist 밖을 가리키는 설정 실수 → 400, 부수효과 없음
    monkeypatch.setenv("OAUTH_REDIRECT_BASE", "http://evil.example.com")
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 400
    # whitelist 먼저 확인: state 소비·사용자 생성·one-time code 발급 모두 없음
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
        codes = (await s.execute(select(OAuthCode))).scalars().all()
    assert users == [] and codes == []


@pytest.mark.asyncio
async def test_callback_unverified_email_id_only_no_email_link(client, factory, _mock_provider):
    # #26: 미검증 email은 신뢰 안 함 → id-only 생성
    # 사용자는 email NULL로 생성(email 기반 연결 없음), (provider, uid)로 식별
    _mock_provider["userinfo"] = {"sub": "ext-999", "email": "unv@e.com", "email_verified": False}
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 302  # id-only 성공, 403 아님
    async with factory() as s:
        user = (await s.execute(select(User))).scalar_one()
        ident = (await s.execute(select(AuthIdentity).where(AuthIdentity.provider_uid == "ext-999"))).scalar_one()
    assert user.email is None  # 미검증 email은 users에 기록 안 됨
    assert ident.user_id == user.id and ident.provider == "google"


@pytest.mark.asyncio
@pytest.mark.parametrize(("provider", "profile"), [
    ("google", {"sub": "contact-id", "email": "unv@e.com", "email_verified": False}),
    ("naver", {"resultcode": "00", "response": {"id": "contact-id", "email": "unv@e.com"}}),
])
async def test_callback_unverified_email_does_not_hijack_existing_account(
    client, factory, _mock_provider, provider, profile
):
    # #26 보안: 기존 사용자와 같은 미검증 email(구글 미검증, 네이버는 항상 미검증)은 그 계정에 연결되면 안 됨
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
    assert ident.user_id != victim_id  # 피해자가 아니라 새 id-only 사용자에 연결


# 실제 깃허브 /user 모양 — 주소를 비공개로 둔 사용자는 email이 null
GITHUB_USER = {"id": 583231, "login": "octocat", "name": "The Octocat", "email": None}


@pytest.mark.asyncio
async def test_callback_github_uses_verified_primary_email_and_login(client, factory, _mock_provider):
    _mock_provider["userinfo"] = GITHUB_USER
    _mock_provider["emails"] = [
        {"email": "583231+octocat@users.noreply.github.com", "primary": False, "verified": True, "visibility": None},
        {"email": "octo@e.com", "primary": True, "verified": True, "visibility": "private"},
    ]
    raw_state = await _seed_state(factory, "github")
    resp = await _cb(client, "github", raw_state)
    assert resp.status_code == 302
    async with factory() as s:
        ident = (await s.scalars(select(AuthIdentity))).one()
        user = await s.get(User, ident.user_id)
    assert (ident.provider, ident.provider_uid, ident.email) == ("github", "583231", "octo@e.com")
    assert user.email == "octo@e.com" and user.email_verified_at is not None
    assert user.username == "octocat"
    # 깃허브 토큰 endpoint는 JSON을 요청해야 JSON으로 답함
    assert _FakeAsyncClient.posts[-1]["headers"] == {"Accept": "application/json"}


@pytest.mark.asyncio
@pytest.mark.parametrize(("emails", "stored"), [
    ([], None),  # user:email 미동의 — 목록이 비어 있음
    (httpx.ConnectError("emails unreachable"), None),
    ([{"email": "unv@e.com", "primary": True, "verified": False, "visibility": "public"}], "unv@e.com"),
    # 검증됐어도 기본(primary) 주소가 아니면 쓰지 않음
    ([{"email": "unv@e.com", "primary": False, "verified": True, "visibility": None}], None),
])
async def test_callback_github_without_verified_primary_email_is_id_only(
    client, factory, _mock_provider, emails, stored
):
    async with factory() as s:
        victim = User(email="unv@e.com", username="victim", password_hash="x")
        s.add(victim); await s.flush(); victim_id = victim.id
        await s.commit()
    # /user의 공개 email도 믿지 않음
    _mock_provider["userinfo"] = {**GITHUB_USER, "email": "unv@e.com"}
    _mock_provider["emails"] = emails
    raw_state = await _seed_state(factory, "github")
    resp = await _cb(client, "github", raw_state)
    assert resp.status_code == 302  # 로그인은 성공 — 깃허브 id로 식별
    async with factory() as s:
        ident = (await s.scalars(select(AuthIdentity))).one()
        user = await s.get(User, ident.user_id)
    assert (ident.provider, ident.provider_uid, ident.email) == ("github", "583231", stored)
    assert user.email is None and user.email_verified_at is None
    assert ident.user_id != victim_id


@pytest.mark.asyncio
async def test_callback_github_error_in_200_token_response_is_clean_400(client, factory, monkeypatch):
    # 깃허브는 틀린·만료된 code를 HTTP 200 + {"error": ...}로 알림 (access_token 없음)
    monkeypatch.setattr(_FakeAsyncClient, "_token", {
        "error": "bad_verification_code",
        "error_description": "The code passed is incorrect or expired.",
    })
    raw_state = await _seed_state(factory, "github")
    resp = await _cb(client, "github", raw_state)
    assert resp.status_code == 400
    async with factory() as s:
        assert (await s.scalars(select(AuthIdentity))).all() == []


@pytest.mark.asyncio
async def test_callback_unknown_state_400(client, factory):
    resp = await _cb(client, "google", "never-issued-state")
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_callback_expired_state_400(client, factory):
    raw_state = await _seed_state(factory, "google", ttl=-1)  # 이미 만료
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_concurrent_callback_consumes_state_exactly_once(factory, _mock_provider):
    """실제 연결 간 동시성(요청마다 별도 DB 연결)에서 state가 1회만 쓰이는지 확인"""
    N = 12
    raw_state = await _seed_state(factory, "google")
    engine = create_async_engine(_async_test_url(), pool_size=N + 2, max_overflow=4)
    sf = async_sessionmaker(engine, expire_on_commit=False)
    app = FastAPI()
    app.include_router(router)

    async def _override_session():
        """동시 요청마다 pool에서 별도 연결의 세션을 주는 의존성 함수"""
        async with sf() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            async def attempt():
                """같은 state로 callback을 한 번 호출하고 status code를 돌려주는 함수"""
                # redirect_uri 파라미터는 callback이 받지 않으므로 무시됨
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
    # state race로 사용자 중복 없음
    async with factory() as s:
        users = (await s.execute(select(User).where(User.email == "sns@e.com"))).scalars().all()
    assert len(users) == 1


@pytest.mark.asyncio
async def test_callback_no_email_id_only_provisions_user(client, factory, _mock_provider):
    # #26: email 없는 프로필(예: 이메일 심사 전 카카오) → id-only 사용자(email NULL), (provider, uid)로 식별
    # 403도 IntegrityError도 없음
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
    # #26: 돌아온 id-only SNS 사용자(email 없음)는 (provider, uid)로 다시 식별, 중복 생성 없음
    # 이어서 검증된 email을 주면 그 사용자의 email이 채워짐(_backfill_verified_email)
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
    assert len(users) == 1 and len(idents) == 1  # 재사용, 중복 없음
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
async def test_callback_existing_email_links_new_provider_no_500(
    client, factory, _mock_provider, security_events, source
):
    """인증된 기존 계정(local 또는 카카오)과 같은 검증된 email의 구글 로그인 → 그 계정에 합쳐지고 500 없음"""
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
    assert len(users) == 1  # 계정 중복 없음
    assert users[0].email_verified_at == verified_at
    assert (issued_code.user_id, issued_code.code_hash) == (existing_id, _hash(code))
    assert ident.user_id == existing_id  # 기존 사용자에 연결

    # 연결된 뒤의 로그인은 기록하지 않음 → 이벤트는 처음 연결할 때 한 번
    assert (await _cb(client, "google", await _seed_state(factory, "google"))).status_code == 302
    assert [(e["event"], e["user_id"]) for e in security_events] == [("sns_auto_link", existing_id)]


@pytest.mark.asyncio
async def test_password_recovery_allows_google_linking(client, factory, _mock_provider, smtp_outbox, monkeypatch):
    """미인증 local 계정이 비밀번호 재설정으로 인증된 뒤에야 같은 email의 구글 로그인이 합쳐지는지 확인"""
    email = "sample@example.com"
    base = "https://app.example.com"
    monkeypatch.setenv("APP_BASE_URL", base)
    _mock_provider["userinfo"] = {"sub": "google-id", "email": email, "email_verified": True}

    def mail_token(path):
        """방금 온 메일 하나에서 {base}/{path}?token= 링크의 토큰을 꺼내고 outbox를 비우는 함수"""
        message, = smtp_outbox
        assert str(message["To"]) == email
        prefix = f"{base}/{path}?token="
        token, = [word.removeprefix(prefix) for word in message.get_content().split() if word.startswith(prefix)]
        smtp_outbox.clear()
        return token

    async def google_callback():
        """authorize부터 시작해 구글 callback까지 실행하고 callback 응답을 돌려주는 함수"""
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
    async with factory.begin() as s:  # 로그인 차단 도입 전에 가입해 미인증으로 로그인하던 계정
        await s.execute(update(User).values(email_verification_required=False))
    previous_login = await client.post("/auth/login", json=credentials)
    assert previous_login.status_code == 200
    previous_refresh = previous_login.cookies["refresh_token"]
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
    # #20: 네이버는 인증 실패·취소를 HTTP 200 + {resultcode!="00", response 없음}으로 줌
    # 검사 없이 response["id"]를 읽으면 KeyError → 500, 깔끔한 4xx여야 함
    _mock_provider["userinfo"] = {"resultcode": "024", "message": "user cancelled"}
    raw_state = await _seed_state(factory, "naver")
    resp = await _cb(client, "naver", raw_state)
    assert 400 <= resp.status_code < 500
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
    assert users == []  # provider 에러면 사용자 생성 없음


@pytest.mark.asyncio
async def test_callback_email_verified_string_false_is_untrusted_id_only(client, factory, _mock_provider):
    # #20 + #26: bool("false") == True라서 문자열 "false"가 검증 관문을 통과할 수 있었음
    # 명시적 참 값 판정은 "false"를 미검증으로 처리 → email 신뢰 안 함
    # → id-only 생성 (user.email은 NULL, x@e.com과 연결 안 됨)
    _mock_provider["userinfo"] = {"sub": "ext-strfalse", "email": "x@e.com", "email_verified": "false"}
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 302  # id-only (미검증 email은 신뢰만 안 할 뿐 에러 아님)
    async with factory() as s:
        user = (await s.execute(select(User))).scalar_one()
    assert user.email is None  # 문자열 "false"의 email은 신뢰·기록 안 됨


@pytest.mark.asyncio
async def test_callback_accepts_real_provider_shape_code_state_only(client, factory):
    # #21: 실제 provider redirect 그대로 — code + state만, redirect_uri 없음
    # 예전엔 redirect_uri가 필수라 실제 callback마다 422, 이제는 one-time code를 붙여 설정된 성공 URL로 302
    raw_state = await _seed_state(factory, "google")
    resp = await client.get(
        "/auth/oauth/google/callback",
        params={"code": "prov-code", "state": raw_state},  # redirect_uri 없음
        headers={"Cookie": f"{BROWSER_COOKIE}={BROWSER_NONCE}"},
        follow_redirects=False,
    )
    assert resp.status_code == 302  # 422 아님
    location = resp.headers["location"]
    assert location.startswith(WHITELISTED)
    assert "code=" in up.urlparse(location).query


@pytest.mark.asyncio
async def test_callback_provider_error_redirect_is_clean_400_not_422(client, factory):
    # #25: provider 거부·취소·invalid_scope는 code 없이 ?error=&error_description=&state=로 돌아옴
    # provider 메시지를 담은 깔끔한 400이어야 함 — 필수 `code` 때문에 나는 422 스키마 에러는 절대 안 됨
    raw_state = await _seed_state(factory, "kakao")
    resp = await client.get(
        "/auth/oauth/kakao/callback",
        params={
            "error": "invalid_scope",
            "error_description": "Invalid scope: account_email",
            "state": raw_state,
        },  # code 없음
        follow_redirects=False,
    )
    assert resp.status_code == 400  # 422 아님
    assert "account_email" in resp.json()["detail"]  # provider 메시지가 그대로 보임
    # provider 에러면 사용자 생성·one-time code 발급 없음
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
        codes = (await s.execute(select(OAuthCode))).scalars().all()
    assert users == [] and codes == []


@pytest.mark.asyncio
async def test_callback_missing_code_is_clean_400_not_422(client, factory):
    # code도 error도 없는 잘못된 callback → 422가 아니라 깔끔한 400
    raw_state = await _seed_state(factory, "google")
    resp = await client.get(
        "/auth/oauth/google/callback",
        params={"state": raw_state},  # code 없음, error 없음
        follow_redirects=False,
    )
    assert resp.status_code == 400


# --- provider HTTP 경계 실패는 500이 아니라 깔끔한 400이어야 함 (F8 버그) ---
# 테스트 본문에서 autouse _mock_provider를 덮어씀: monkeypatch가 autouse fixture 다음에 실행되므로
# 실패하는 가짜가 이김, 감싸지 않은 provider 에러(status 에러·JSON 아닌 body)가 더 이상
# callback의 ProviderError 처리 밖으로 새지 않음을 각각 증명


@pytest.mark.asyncio
async def test_callback_token_http_error_is_clean_400(client, factory, monkeypatch):
    # 토큰 교환 POST가 전송·status 에러 → 깔끔한 400, 부수효과 없음
    class _TokenHTTPErrorClient:
        """가짜 httpx.AsyncClient: 토큰 교환 post가 httpx.HTTPError"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):  # 토큰 교환 실패
            raise httpx.HTTPError("boom")

        async def get(self, url, **kwargs):  # 여기까지 오지 않음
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
    # 토큰 교환은 성공, userinfo GET이 에러 → 깔끔한 400, 부수효과 없음
    class _UserinfoHTTPErrorClient:
        """가짜 httpx.AsyncClient: 토큰 교환은 성공, userinfo get이 httpx.HTTPError"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):  # 토큰 교환 성공
            return _FakeResp({"access_token": "provider-access-token"})

        async def get(self, url, **kwargs):  # userinfo 조회 실패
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
    # 토큰 응답 body가 JSON 아님 (resp.json()이 ValueError) → 깔끔한 400
    class _NonJSONResp:
        """JSON이 아닌 body를 흉내 내는 가짜 httpx 응답: json()은 ValueError"""

        def raise_for_status(self):
            return None

        def json(self):
            raise ValueError("not json")

    class _NonJSONClient:
        """가짜 httpx.AsyncClient: 토큰 교환 post가 JSON 아닌 응답"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):  # 토큰 body가 JSON 아님
            return _NonJSONResp()

        async def get(self, url, **kwargs):  # 여기까지 오지 않음
            return _FakeResp({"sub": "ext-x", "email": "x@e.com", "email_verified": True})

    monkeypatch.setattr(providers.httpx, "AsyncClient", _NonJSONClient)
    raw_state = await _seed_state(factory, "google")
    resp = await _cb(client, "google", raw_state)
    assert resp.status_code == 400
    async with factory() as s:
        users = (await s.execute(select(User))).scalars().all()
        codes = (await s.execute(select(OAuthCode))).scalars().all()
    assert users == [] and codes == []
