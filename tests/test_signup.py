"""phase4.ckpt1 #1 — POST /auth/signup 검증 (F2)"""
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import AuthIdentity, User
from app.routes.auth_local import router
from tests.test_migration import _async_test_url


@pytest_asyncio.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    # DB 격리는 conftest의 autouse _clean_db fixture가 한곳에서 처리
    engine = make_engine(_async_test_url())
    sf = async_sessionmaker(engine, expire_on_commit=False)
    yield sf
    await engine.dispose()


@pytest_asyncio.fixture
async def client(factory):
    """auth_local 라우터만 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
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


def _creds():
    """테스트마다 겹치지 않는 가입 정보(username·email·비밀번호)를 만드는 함수"""
    tag = uuid.uuid4().hex[:12]
    return {"username": f"user-{tag}", "email": f"{tag}@e.com", "password": "S3cret-pass!"}


@pytest.mark.asyncio
async def test_signup_returns_201(client):
    resp = await client.post("/auth/signup", json=_creds())
    assert resp.status_code == 201


@pytest.mark.asyncio
async def test_signup_stores_argon2_hash_not_plaintext(client, factory):
    creds = _creds()
    resp = await client.post("/auth/signup", json=creds)
    assert resp.status_code == 201
    async with factory() as s:
        user = (
            await s.execute(select(User).where(User.email == creds["email"]))
        ).scalar_one()
    assert user.password_hash.startswith("$argon2")
    assert user.password_hash != creds["password"]


@pytest.mark.asyncio
async def test_signup_creates_local_identity(client, factory):
    creds = _creds()
    await client.post("/auth/signup", json=creds)
    async with factory() as s:
        user = (
            await s.execute(select(User).where(User.email == creds["email"]))
        ).scalar_one()
        identity = (
            await s.execute(
                select(AuthIdentity).where(AuthIdentity.user_id == user.id)
            )
        ).scalar_one()
    assert identity.provider == "local"


@pytest.mark.asyncio
async def test_signup_duplicate_email_returns_409(client):
    creds = _creds()
    first = await client.post("/auth/signup", json=creds)
    assert first.status_code == 201
    dup = dict(creds, username=f"user-{uuid.uuid4().hex[:12]}")  # 같은 email, 새 username
    resp = await client.post("/auth/signup", json=dup)
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_signup_duplicate_username_returns_409(client):
    creds = _creds()
    first = await client.post("/auth/signup", json=creds)
    assert first.status_code == 201
    dup = dict(creds, email=f"{uuid.uuid4().hex[:12]}@e.com")  # 같은 username, 새 email
    resp = await client.post("/auth/signup", json=dup)
    assert resp.status_code == 409


async def test_signup_matching_two_accounts_returns_409(client):
    """email은 계정 A와, username은 계정 B와 겹치는 가입도 409인지 확인"""
    account_a, account_b = _creds(), _creds()
    for creds in (account_a, account_b):
        assert (await client.post("/auth/signup", json=creds)).status_code == 201
    resp = await client.post("/auth/signup", json=dict(account_a, username=account_b["username"]))
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_signup_empty_password_422(client):
    # #29: 빈(또는 짧은) 비밀번호는 201로 만들어지지 않고 422로 거절돼야 함
    resp = await client.post("/auth/signup", json=dict(_creds(), password=""))
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_signup_short_password_422(client):
    resp = await client.post("/auth/signup", json=dict(_creds(), password="short"))  # < 8
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_signup_invalid_email_422(client):
    resp = await client.post("/auth/signup", json=dict(_creds(), email="not-an-email"))
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_signup_short_username_422(client):
    resp = await client.post("/auth/signup", json=dict(_creds(), username="ab"))  # < 3
    assert resp.status_code == 422


async def test_signup_rejects_at_in_username(client):
    response = await client.post("/auth/signup", json=dict(_creds(), username="sample@example.com"))
    assert response.status_code == 422
