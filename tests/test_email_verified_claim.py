"""로그인·갱신·SNS 로그인이 발급한 access token의 email_verified claim 검증"""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import OAuthCode, User
from app.routes import auth_local, auth_token, oauth
from app.security.hashing import hash_password
from app.tokens import issue_access, verify_access
from tests.test_migration import _async_test_url

PASSWORD = "S3cret-pass!"
NOW = datetime.now(timezone.utc)


@pytest_asyncio.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    engine = make_engine(_async_test_url())
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest_asyncio.fixture
async def client(factory):
    """로그인·갱신·SNS 라우터를 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
    app = FastAPI()
    for module in (auth_local, auth_token, oauth):
        app.include_router(module.router)

    async def _override_session():
        """운영 get_session 대신 테스트 DB 세션을 주는 의존성 함수"""
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as ac:
        yield ac


async def _login(client, _factory, _user_id):
    """아이디와 비밀번호로 로그인한 응답을 받는 함수"""
    return await client.post("/auth/login", json={"identifier": "claim-user", "password": PASSWORD})


async def _refresh(client, factory, user_id):
    """로그인한 뒤 토큰을 갱신한 응답을 받는 함수"""
    raw = (await _login(client, factory, user_id)).cookies["refresh_token"]
    return await client.post("/auth/token/refresh", json={"refresh_token": raw})


async def _exchange(client, factory, user_id):
    """SNS 로그인의 one-time code를 토큰으로 바꾼 응답을 받는 함수"""
    code = secrets.token_urlsafe()
    async with factory.begin() as s:
        s.add(OAuthCode(
            code_hash=hashlib.sha256(code.encode()).hexdigest(), user_id=user_id,
            expires_at=NOW + timedelta(minutes=5),
        ))
    return await client.post("/auth/oauth/exchange", json={"code": code})


@pytest.mark.parametrize("issue", [_login, _refresh, _exchange], ids=["login", "refresh", "sns"])
@pytest.mark.parametrize(
    ("email", "verified_at", "expected"),
    [("claim@e.com", NOW, True), ("claim@e.com", None, False), (None, None, False)],
    ids=["verified", "unverified", "no-email"],
)
async def test_access_token_carries_email_verified(client, factory, issue, email, verified_at, expected):
    async with factory.begin() as s:
        user = User(
            username="claim-user", email=email, email_verified_at=verified_at, password_hash=hash_password(PASSWORD)
        )
        s.add(user)
    response = await issue(client, factory, user.id)
    assert response.status_code == 200
    claims = verify_access(response.json()["access_token"])
    assert (claims["email"], claims["email_verified"]) == (email, expected)


def test_email_verified_is_false_without_email():
    """인증 시각이 남아 있어도 이메일이 없으면 False인지 확인"""
    token = issue_access(User(id=1, email=None, email_verified_at=NOW))
    assert verify_access(token)["email_verified"] is False
