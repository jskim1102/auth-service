"""phase6.ckpt1 ← F8 — POST /auth/oauth/exchange 검증"""
import asyncio
import hashlib
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.oauth.providers as providers
from app.db import get_session, make_engine
from app.models import OAuthCode, User
from app.oauth.providers import ProviderError, exchange_code, fetch_userinfo, get_provider
from app.routes.oauth import router
from app.tokens import verify_access
from tests.test_migration import _async_test_url


def _hash(raw: str) -> str:
    """code 원문을 sha256 hex로 바꾸는 함수 (app과 같은 계산으로 DB row를 직접 만들기 위해)"""
    return hashlib.sha256(raw.encode()).hexdigest()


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


async def _seed_code(factory, *, ttl=120, used=False):
    """사용자와 one-time code row를 DB에 만들기 위한 함수, 반환값: (code 원문, user_id)"""
    raw = uuid.uuid4().hex + uuid.uuid4().hex
    async with factory() as s:
        user = User(email=f"{uuid.uuid4().hex[:10]}@e.com")
        s.add(user)
        await s.flush()
        s.add(OAuthCode(
            code_hash=_hash(raw),
            user_id=user.id,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl),
            used=used,
        ))
        await s.commit()
        uid = user.id
    return raw, uid


@pytest.mark.asyncio
async def test_exchange_returns_tokens_and_consumes_code(client, factory):
    raw, uid = await _seed_code(factory)
    resp = await client.post("/auth/oauth/exchange", json={"code": raw})
    assert resp.status_code == 200
    body = resp.json()
    assert list(body) == ["access_token"]
    cookie, = resp.cookies.jar
    assert (cookie.name, cookie.path) == ("refresh_token", "/auth")
    assert verify_access(body["access_token"])["sub"] == str(uid)
    async with factory() as s:
        row = (await s.execute(select(OAuthCode).where(OAuthCode.code_hash == _hash(raw)))).scalar_one()
    assert row.used is True


@pytest.mark.asyncio
async def test_exchange_reused_code_returns_400(client, factory):
    raw, _ = await _seed_code(factory)
    first = await client.post("/auth/oauth/exchange", json={"code": raw})
    assert first.status_code == 200
    second = await client.post("/auth/oauth/exchange", json={"code": raw})
    assert second.status_code == 400


@pytest.mark.asyncio
async def test_exchange_expired_code_returns_400(client, factory):
    raw, _ = await _seed_code(factory, ttl=-1)
    resp = await client.post("/auth/oauth/exchange", json={"code": raw})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_exchange_unknown_code_returns_400(client):
    resp = await client.post("/auth/oauth/exchange", json={"code": "no-such-code"})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_concurrent_exchange_winner_gets_tokens_never_500(factory):
    """#17 회귀 — 같은 code로 동시에 exchange해도 이긴 요청 하나는 반드시 토큰을 받는지 확인"""

    # 옛 두 단계 "소비 후 조회"에서는 NoResultFound → 500으로 토큰 없이 남았음
    # 타이밍 의존이라 여러 round 반복, 요청마다 별도 DB 연결을 써야 재현됨
    N, ROUNDS = 12, 6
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
            for rnd in range(ROUNDS):
                raw, uid = await _seed_code(factory)

                async def attempt():
                    """같은 code로 exchange를 한 번 요청하고 (status, 성공 시 body)를 돌려주는 함수"""
                    r = await ac.post("/auth/oauth/exchange", json={"code": raw})
                    return r.status_code, (r.json() if r.status_code == 200 else None)

                results = await asyncio.gather(*[attempt() for _ in range(N)])
                cnt = Counter(s for s, _ in results)
                assert cnt.get(500, 0) == 0, f"round {rnd}: 500 under concurrency: {dict(cnt)}"
                assert cnt.get(200, 0) == 1, f"round {rnd}: winners != 1: {dict(cnt)}"
                assert cnt.get(400, 0) == N - 1, f"round {rnd}: expected {N-1}×400: {dict(cnt)}"
                # 유일한 승자는 올바른 사용자의 유효한 토큰을 받아야 함
                winner_body = next(body for s, body in results if s == 200)
                assert winner_body["access_token"]
                assert verify_access(winner_body["access_token"])["sub"] == str(uid)
    finally:
        await engine.dispose()


# --- provider HTTP 경계: 날것의 httpx·JSON 실패를 ProviderError로 감싸기 (F8 버그) ---
# exchange_code / fetch_userinfo를 직접 부르는 단위 테스트
# 날것의 httpx.HTTPError나 JSON 아닌 body는 ProviderError로 나와야 callback이 깔끔한 400으로 바꿈


class _FakeResp:
    """정상 응답을 흉내 내는 가짜 httpx 응답 (이 파일에서는 쓰이지 않음)"""

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


class _NonJSONResp:
    """JSON이 아닌 body를 흉내 내는 가짜 httpx 응답: raise_for_status는 통과, json()은 ValueError"""

    def raise_for_status(self):
        return None

    def json(self):
        raise ValueError("not json")


@pytest.mark.asyncio
async def test_exchange_code_http_error_raises_provider_error(monkeypatch):
    class _Client:
        """가짜 httpx.AsyncClient: async with 지원, post·get은 항상 httpx.HTTPError"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):
            raise httpx.HTTPError("boom")

        async def get(self, url, **kwargs):
            raise httpx.HTTPError("boom")

    monkeypatch.setattr(providers.httpx, "AsyncClient", _Client)
    with pytest.raises(ProviderError):
        await exchange_code(get_provider("google"), "code", "verifier", "http://x/cb")


@pytest.mark.asyncio
async def test_exchange_code_non_json_raises_provider_error(monkeypatch):
    class _Client:
        """가짜 httpx.AsyncClient: async with 지원, post·get은 JSON 아닌 응답"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):
            return _NonJSONResp()

        async def get(self, url, **kwargs):
            return _NonJSONResp()

    monkeypatch.setattr(providers.httpx, "AsyncClient", _Client)
    with pytest.raises(ProviderError):
        await exchange_code(get_provider("google"), "code", "verifier", "http://x/cb")


@pytest.mark.asyncio
async def test_fetch_userinfo_http_error_raises_provider_error(monkeypatch):
    class _Client:
        """가짜 httpx.AsyncClient: async with 지원, post·get은 항상 httpx.HTTPError"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):
            raise httpx.HTTPError("boom")

        async def get(self, url, **kwargs):
            raise httpx.HTTPError("boom")

    monkeypatch.setattr(providers.httpx, "AsyncClient", _Client)
    with pytest.raises(ProviderError):
        await fetch_userinfo(get_provider("google"), "tok")


@pytest.mark.asyncio
async def test_fetch_userinfo_non_json_raises_provider_error(monkeypatch):
    class _Client:
        """가짜 httpx.AsyncClient: async with 지원, post·get은 JSON 아닌 응답"""

        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):
            return _NonJSONResp()

        async def get(self, url, **kwargs):
            return _NonJSONResp()

    monkeypatch.setattr(providers.httpx, "AsyncClient", _Client)
    with pytest.raises(ProviderError):
        await fetch_userinfo(get_provider("google"), "tok")
