"""비밀번호 해싱이 다른 요청을 막지 않는지, 로그인과 재설정이 겹쳐도 옛 세션이 남지 않는지 검증"""
import asyncio
import hashlib
import secrets
import threading
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import PasswordReset, User
from app.refresh import issue_refresh
from app.routes import auth_local, auth_reset, auth_token, verify
from app.security import hashing
from tests.test_migration import _async_test_url

EMAIL = "hash@e.com"
PASSWORD = "S3cret-pass!"
NEW_PASSWORD = "N3w-secret-pass!"


@pytest_asyncio.fixture
async def engine():
    """연결 사용량을 확인할 수 있게 engine을 주는 fixture"""
    engine = make_engine(_async_test_url())
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def factory(engine):
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest_asyncio.fixture
async def client(factory):
    """로그인·재설정·갱신·공개키 라우터를 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
    app = FastAPI()
    for module in (auth_local, auth_reset, auth_token, verify):
        app.include_router(module.router)

    async def _override_session():
        """운영 get_session 대신 테스트 DB 세션을 주는 의존성 함수"""
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture
async def account(factory):
    """비밀번호와 재설정 토큰이 있는 사용자를 만드는 fixture, 반환값: (사용자 번호, 재설정 토큰)"""
    raw = secrets.token_urlsafe()
    async with factory() as s:
        user = User(email=EMAIL, username="hash-user", password_hash=hashing.hash_password(PASSWORD))
        s.add(user)
        await s.flush()
        s.add(PasswordReset(
            token_hash=hashlib.sha256(raw.encode()).hexdigest(), user_id=user.id,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        ))
        await s.commit()
        return user.id, raw


class _Gate:
    """argon2 계산을 원하는 시점까지 붙잡아 두는 장치"""

    def __init__(self, monkeypatch):
        self._entered = threading.Event()
        self._released = threading.Event()
        for name in ("hash", "verify"):
            monkeypatch.setattr(hashing._pwd_context, name, self._hold(getattr(hashing._pwd_context, name)))

    def _hold(self, original):
        """원래 계산을 release() 뒤로 미루는 감싼 함수를 만드는 함수"""
        def held(*args):
            """도착을 알리고 기다렸다가 원래 함수를 실행"""
            self._entered.set()
            self._released.wait(1)  # 이벤트 루프를 막는 구현이면 영원히 멈추지 않게 제한
            return original(*args)
        return held

    async def entered(self):
        """계산이 시작될 때까지 기다리는 함수"""
        async with asyncio.timeout(5):
            while not self._entered.is_set():
                await asyncio.sleep(0.01)

    def release(self):
        """붙잡아 둔 계산을 모두 진행시키는 함수"""
        self._released.set()


def _login(client):
    """로그인 요청을 만드는 함수"""
    return client.post("/auth/login", json={"identifier": EMAIL, "password": PASSWORD})


async def test_twenty_logins_do_not_delay_other_requests(client, factory, account, monkeypatch):
    # 20건은 DB 연결 pool 최대치(15개)보다 많음
    async with factory() as s:
        refresh = await issue_refresh(s, account[0])
    gate = _Gate(monkeypatch)
    logins = [asyncio.create_task(_login(client)) for _ in range(20)]
    await gate.entered()

    jwks = await client.get("/.well-known/jwks.json")
    refreshed = await client.post("/auth/token/refresh", json={"refresh_token": refresh})
    finished_early = sum(task.done() for task in logins)
    gate.release()
    responses = await asyncio.gather(*logins)

    assert (jwks.status_code, refreshed.status_code) == (200, 200)
    assert finished_early == 0
    assert [r.status_code for r in responses] == [200] * 20


@pytest.mark.parametrize("route", ["login", "signup", "reset"])
async def test_no_db_connection_is_held_while_hashing(client, engine, account, monkeypatch, route):
    path, body, expected = {
        "login": ("/auth/login", {"identifier": EMAIL, "password": PASSWORD}, 200),
        "signup": ("/auth/signup", {"username": "new-user", "email": "new@e.com", "password": NEW_PASSWORD}, 201),
        "reset": ("/auth/password/reset", {"token": account[1], "new_password": NEW_PASSWORD}, 204),
    }[route]
    gate = _Gate(monkeypatch)
    request = asyncio.create_task(client.post(path, json=body))
    await gate.entered()
    hashing_in_progress, connections = not request.done(), engine.pool.checkedout()
    gate.release()
    response = await request

    assert (hashing_in_progress, connections) == (True, 0)
    assert response.status_code == expected


async def test_login_is_refused_when_password_changes_during_check(client, account, security_events, monkeypatch):
    user_id, reset_token = account
    new_hash = hashing.hash_password(NEW_PASSWORD)
    gate = _Gate(monkeypatch)
    login = asyncio.create_task(_login(client))
    await gate.entered()

    # 로그인이 옛 비밀번호를 확인하는 동안 재설정이 끝남 (새 해시 계산은 gate에 걸리지 않게 미리 준비)
    async def ready_hash(_password):
        """미리 계산한 해시를 돌려주는 가짜 함수"""
        return new_hash

    monkeypatch.setattr(auth_reset, "hash_password_async", ready_hash)
    reset = await client.post("/auth/password/reset", json={"token": reset_token, "new_password": NEW_PASSWORD})
    gate.release()
    response = await login

    assert (reset.status_code, response.status_code) == (204, 401)
    assert [(e["event"], e["user_id"]) for e in security_events] == [
        ("password_reset", user_id), ("login_failed", user_id),
    ]


async def test_reset_waits_for_login_and_revokes_its_session(client, factory, account, monkeypatch):
    # 로그인이 refresh를 저장하기 직전에 멈춤 → 재설정은 users row lock을 기다려야 함
    issuing, proceed = asyncio.Event(), asyncio.Event()

    async def paused_issue(*args, **kwargs):
        """저장 직전에 멈췄다가 원래 issue_refresh를 실행하는 함수"""
        issuing.set()
        await proceed.wait()
        return await issue_refresh(*args, **kwargs)

    monkeypatch.setattr(auth_local, "issue_refresh", paused_issue)
    login = asyncio.create_task(_login(client))
    async with asyncio.timeout(5):
        await issuing.wait()
    reset = asyncio.create_task(
        client.post("/auth/password/reset", json={"token": account[1], "new_password": NEW_PASSWORD})
    )
    try:
        async with asyncio.timeout(5), factory() as s:
            while not await s.scalar(text("SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted)")):
                assert not reset.done(), "reset이 진행 중인 로그인을 기다리지 않음"
                await asyncio.sleep(0.01)
    finally:
        proceed.set()
    assert (await reset).status_code == 204
    refresh = (await login).cookies["refresh_token"]
    assert (await client.post("/auth/token/refresh", json={"refresh_token": refresh})).status_code == 401


async def test_reset_with_invalid_token_does_not_hash(client, monkeypatch):
    def unexpected(*_args):
        """불리면 실패하는 가짜 함수"""
        raise AssertionError("무효 토큰에 argon2를 계산함")

    monkeypatch.setattr(hashing._pwd_context, "hash", unexpected)
    resp = await client.post("/auth/password/reset", json={"token": "unknown", "new_password": NEW_PASSWORD})
    assert resp.status_code == 400
