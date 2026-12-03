"""phase7.ckpt1 ← F9 — GET /auth/me (Bearer 보호) 검증"""
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import AuthIdentity, User
from app.routes.me import router
from app.tokens import issue_access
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
    """me 라우터만 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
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


@pytest_asyncio.fixture
async def user_with_identities(factory):
    """로그인 수단 두 개(local + google)가 연결된 사용자를 DB에 넣어 두는 fixture"""
    async with factory() as s:
        u = User(email=f"{uuid.uuid4().hex[:10]}@e.com", username=f"u-{uuid.uuid4().hex[:8]}",
                 password_hash="x")
        s.add(u)
        await s.flush()
        s.add(AuthIdentity(user_id=u.id, provider="local", provider_uid=u.email, email=u.email))
        s.add(AuthIdentity(user_id=u.id, provider="google", provider_uid="g-1", email=u.email))
        await s.commit()
        await s.refresh(u)
        return u


def _bearer(token):
    """토큰으로 Authorization: Bearer header dict를 만드는 함수"""
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_me_valid_bearer_returns_profile_with_identities(client, user_with_identities):
    token = issue_access(user_with_identities)
    resp = await client.get("/auth/me", headers=_bearer(token))
    assert resp.status_code == 200
    body = resp.json()
    assert body["id"] == user_with_identities.id
    assert body["email"] == user_with_identities.email
    assert body["username"] == user_with_identities.username
    assert set(body["identities"]) == {"local", "google"}


@pytest.mark.asyncio
async def test_me_missing_token_401(client):
    resp = await client.get("/auth/me")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_me_malformed_header_401(client):
    resp = await client.get("/auth/me", headers={"Authorization": "NotBearer xyz"})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_me_tampered_token_401(client, user_with_identities):
    token = issue_access(user_with_identities)
    # 서명 끝 세 글자를 바꿔 변조 → 서명 검증 실패
    tampered = token[:-3] + ("aaa" if not token.endswith("aaa") else "bbb")
    resp = await client.get("/auth/me", headers=_bearer(tampered))
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_me_garbage_token_401(client):
    resp = await client.get("/auth/me", headers=_bearer("not-a-jwt"))
    assert resp.status_code == 401
