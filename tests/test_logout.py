"""phase4.ckpt2 #3 — POST /auth/logout 검증 (F6)"""
import asyncio
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import RefreshToken, User
from app.refresh import _hash, issue_refresh, revoke_session, rotate_refresh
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


@pytest_asyncio.fixture
async def user(factory):
    """refresh 발급 대상이 될 사용자 하나를 DB에 넣어 두는 fixture"""
    async with factory() as s:
        u = User(email=f"{uuid.uuid4().hex[:12]}@e.com")
        s.add(u)
        await s.commit()
        await s.refresh(u)
        return u


async def _row(factory, raw):
    """토큰 원문으로 refresh_tokens row를 조회하기 위한 함수, 없으면 None"""
    async with factory() as s:
        return (
            await s.execute(
                select(RefreshToken).where(RefreshToken.token_hash == _hash(raw))
            )
        ).scalar_one_or_none()


@pytest.mark.asyncio
async def test_logout_revokes_and_returns_204(client, factory, user):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    resp = await client.post("/auth/logout", json={"refresh_token": raw})
    assert resp.status_code == 204
    row = await _row(factory, raw)
    assert row.revoked is True


@pytest.mark.asyncio
async def test_logout_already_revoked_still_204(client, factory, user):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    first = await client.post("/auth/logout", json={"refresh_token": raw})
    assert first.status_code == 204
    second = await client.post("/auth/logout", json={"refresh_token": raw})
    assert second.status_code == 204


@pytest.mark.asyncio
async def test_logout_unknown_token_still_204(client):
    resp = await client.post("/auth/logout", json={"refresh_token": "not-a-real-token"})
    assert resp.status_code == 204


@pytest.mark.asyncio
async def test_logout_with_rotated_token_revokes_whole_login(client, factory, user):
    # 공격자가 먼저 갱신해 새 토큰을 가진 상황 — 사용자는 이미 교체된 옛 토큰으로 로그아웃
    async with factory() as s:
        old = await issue_refresh(s, user.id)
        current = await rotate_refresh(s, old)

    resp = await client.post("/auth/logout", json={"refresh_token": old})
    assert resp.status_code == 204
    assert (await _row(factory, current)).revoked is True


@pytest.mark.asyncio
async def test_logout_keeps_other_logins(client, factory, user):
    # 같은 사용자의 다른 로그인(다른 chain)은 그대로
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
        other = await issue_refresh(s, user.id)

    resp = await client.post("/auth/logout", json={"refresh_token": raw})
    assert resp.status_code == 204
    assert (await _row(factory, other)).revoked is False


@pytest.mark.asyncio
async def test_logout_revokes_successor_of_concurrent_rotation(client, factory, user, monkeypatch, security_events):
    # 로그아웃이 갱신의 row lock을 기다리는 사이 commit된 후속 토큰도 revoke되는지 확인
    async with factory() as rotating:
        raw = await issue_refresh(rotating, user.id)
        commit = rotating.commit
        monkeypatch.setattr(rotating, "commit", rotating.flush)  # commit 대신 flush → rotation의 row lock 유지
        successor = await rotate_refresh(rotating, raw)
        # 이 연결(rotating)이 막고 있는 다른 backend가 있는지 = 로그아웃이 lock 대기 중인지
        waiting = text("""
            SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted
                           AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))
        """)
        logout = asyncio.create_task(client.post("/auth/logout", json={"refresh_token": raw}))
        try:
            async with asyncio.timeout(5):
                while not await rotating.scalar(waiting):
                    await asyncio.sleep(0.01)
        finally:
            await commit()
            resp = await logout
    assert resp.status_code == 204
    assert (await _row(factory, successor)).revoked is True
    assert security_events == []  # 정상 토큰으로 로그아웃한 것 → 재사용이 아님


@pytest.mark.asyncio
async def test_logout_db_failure_is_not_reported_as_success(factory, user):
    # revoke하지 못했으면 예외가 올라와야 함 (→500) — 삼키면 세션이 살아 있는데 204가 나감
    async with factory() as blocking, factory() as s:
        raw = await issue_refresh(blocking, user.id)
        await blocking.execute(select(RefreshToken).with_for_update())
        await s.execute(text("SET lock_timeout = '100ms'"))
        await s.commit()
        with pytest.raises(DBAPIError):
            await revoke_session(s, raw)


@pytest.mark.asyncio
async def test_logout_from_cookie_revokes_with_empty_body(client, factory, user):
    # #28 P1: 브라우저는 refresh를 httpOnly 쿠키로 들고 {}를 POST함
    # → logout은 body를 요구하지 않고 쿠키를 읽어야 함 → revoke → 204
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    client.cookies.set("refresh_token", raw)
    resp = await client.post("/auth/logout", json={})  # 빈 body, refresh는 쿠키에
    assert resp.status_code == 204
    row = await _row(factory, raw)
    assert row.revoked is True


@pytest.mark.parametrize("path", ["/auth", "/"])  # '/'는 이전 버전이 발급한 쿠키
async def test_logout_removes_the_browser_cookie(client, factory, user, path):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    client.base_url = "https://auth.example"
    client.cookies.set("refresh_token", raw, domain="auth.example", path=path)
    assert (await client.post("/auth/logout")).status_code == 204
    assert not list(client.cookies.jar)
    assert (await _row(factory, raw)).revoked is True


@pytest.mark.asyncio
async def test_logout_no_cookie_no_body_still_204(client):
    # 어디에도 refresh 없음 → 그래도 204 (idempotent, enumeration 없음), 422 아님
    resp = await client.post("/auth/logout", json={})
    assert resp.status_code == 204


async def test_logout_with_rotated_token_is_logged_as_reuse(client, factory, user, security_events):
    async with factory() as s:
        old = await issue_refresh(s, user.id)
        await rotate_refresh(s, old)
    await client.post("/auth/logout", json={"refresh_token": old})
    assert [(e["event"], e["user_id"]) for e in security_events] == [("refresh_reuse", user.id)]


async def test_normal_logout_is_not_logged(client, factory, user, security_events):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    for _ in range(2):  # 두 번째는 이미 끝난 세션의 토큰
        await client.post("/auth/logout", json={"refresh_token": raw})
    assert security_events == []
