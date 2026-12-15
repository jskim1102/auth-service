"""phase4.ckpt2 #2 — POST /auth/login 검증 (F3)"""
import secrets
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import User
from app.routes.auth_local import router
from app.security.hashing import hash_password
from app.tokens import verify_access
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


@pytest_asyncio.fixture
async def seeded_user(factory):
    """비밀번호를 아는 local 사용자를 DB에 직접 넣어 두는 fixture, 반환값: {username, email, password}"""
    tag = uuid.uuid4().hex[:12]
    username = f"user-{tag}"
    email = f"{tag}@e.com"
    password = "S3cret-pass!"
    async with factory() as s:
        user = User(email=email, username=username, password_hash=hash_password(password))
        s.add(user)
        await s.commit()
    return {"username": username, "email": email, "password": password}


@pytest.mark.asyncio
async def test_login_by_username_returns_tokens(client, seeded_user):
    resp = await client.post(
        "/auth/login",
        json={"identifier": seeded_user["username"], "password": seeded_user["password"]},
    )
    assert resp.status_code == 200
    assert list(resp.json()) == ["access_token"]


@pytest.mark.asyncio
async def test_login_by_email_returns_tokens(client, seeded_user):
    resp = await client.post(
        "/auth/login",
        json={"identifier": seeded_user["email"], "password": seeded_user["password"]},
    )
    assert resp.status_code == 200
    assert resp.json()["access_token"]


async def test_email_login_uses_only_email_owner(client, factory, seeded_user):
    """'@'가 든 identifier는 email 컬럼으로만 조회되는지 확인"""
    email = seeded_user["email"]
    other_password = secrets.token_urlsafe()

    # 다른 사용자의 username이 같은 문자열인 경우 (옛 '@' 허용 시절 데이터)
    async with factory.begin() as s:
        s.add(User(username=email, email="legacy@example.com", password_hash=hash_password(other_password)))

    owner = await client.post("/auth/login", json={"identifier": email, "password": seeded_user["password"]})
    assert owner.status_code == 200
    assert verify_access(owner.json()["access_token"])["email"] == email
    other = await client.post("/auth/login", json={"identifier": email, "password": other_password})
    assert other.status_code == 401


@pytest.mark.asyncio
async def test_login_returns_refresh_only_in_httponly_auth_cookie(client, seeded_user):
    resp = await client.post(
        "/auth/login",
        json={"identifier": seeded_user["email"], "password": seeded_user["password"]},
    )
    assert resp.status_code == 200
    assert resp.cookies.get("refresh_token") not in (None, *resp.json().values())
    # 옛 '/' 경로 쿠키는 삭제하고 '/auth'에만 새로 설정
    deleted, created = [h.lower() for h in resp.headers.get_list("set-cookie")]
    assert "max-age=0" in deleted and "path=/;" in deleted
    assert "httponly" in created and "path=/auth;" in created


@pytest.mark.asyncio
async def test_login_refresh_cookie_secure_flag(client, seeded_user, monkeypatch):
    # #28 P1: COOKIE_SECURE=true → refresh 쿠키에 Secure
    monkeypatch.setenv("COOKIE_SECURE", "true")
    resp = await client.post(
        "/auth/login",
        json={"identifier": seeded_user["email"], "password": seeded_user["password"]},
    )
    assert "secure" in resp.headers.get("set-cookie", "").lower()


@pytest.mark.asyncio
async def test_login_refresh_cookie_secure_off_for_local_http(client, seeded_user, monkeypatch):
    # COOKIE_SECURE=false (로컬 http 개발) → Secure 생략
    monkeypatch.setenv("COOKIE_SECURE", "false")
    resp = await client.post(
        "/auth/login",
        json={"identifier": seeded_user["email"], "password": seeded_user["password"]},
    )
    assert "secure" not in resp.headers.get("set-cookie", "").lower()


@pytest.mark.asyncio
async def test_login_access_token_verifies(client, seeded_user):
    resp = await client.post(
        "/auth/login",
        json={"identifier": seeded_user["email"], "password": seeded_user["password"]},
    )
    claims = verify_access(resp.json()["access_token"])
    assert claims["email"] == seeded_user["email"]


@pytest.mark.asyncio
async def test_login_bad_password_returns_401(client, seeded_user):
    resp = await client.post(
        "/auth/login",
        json={"identifier": seeded_user["email"], "password": "wrong-password"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_login_unknown_identifier_returns_401(client):
    resp = await client.post(
        "/auth/login",
        json={"identifier": "nobody@nowhere.com", "password": "whatever"},
    )
    assert resp.status_code == 401


async def test_failed_login_is_logged_without_input(client, security_events, seeded_user, factory):
    async with factory() as s:
        user_id = await s.scalar(select(User.id).where(User.email == seeded_user["email"]))

    wrong = {"identifier": seeded_user["email"], "password": "wrong-pass-123"}
    unknown = {"identifier": "nobody@e.com", "password": "wrong-pass-123"}
    for body in (wrong, unknown):
        assert (await client.post("/auth/login", json=body)).status_code == 401

    assert [(e["event"], e["user_id"]) for e in security_events] == [
        ("login_failed", user_id), ("login_failed", None),
    ]
    assert all(set(e) == {"event", "ts", "ip", "user_id"} for e in security_events)


async def test_successful_login_is_not_logged(client, security_events, seeded_user):
    body = {"identifier": seeded_user["email"], "password": seeded_user["password"]}
    assert (await client.post("/auth/login", json=body)).status_code == 200
    assert security_events == []
