"""phase4.ckpt2 #3 — POST /auth/logout 검증 (F6)"""
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import RefreshToken, User
from app.refresh import _hash, issue_refresh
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
async def test_logout_does_not_burn_chain(client, factory, user):
    # chain 하나에 살아 있는 토큰 둘 (rotation이 만든 형제 토큰을 흉내)
    # 하나를 로그아웃해도 형제는 revoke되면 안 됨 — 그건 chain revoke(재사용 경로)만 가능
    async with factory() as s:
        raw1 = await issue_refresh(s, user.id)
        chain_id = (
            await s.execute(
                select(RefreshToken.chain_id).where(
                    RefreshToken.token_hash == _hash(raw1)
                )
            )
        ).scalar_one()
        raw2 = await issue_refresh(s, user.id, chain_id=chain_id)  # 같은 chain의 형제 토큰

    resp = await client.post("/auth/logout", json={"refresh_token": raw1})
    assert resp.status_code == 204

    row1 = await _row(factory, raw1)
    row2 = await _row(factory, raw2)
    assert row1.revoked is True       # 로그아웃한 토큰은 revoke
    assert row2.revoked is False      # 같은 chain의 형제는 그대로 (chain revoke 없음)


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


@pytest.mark.asyncio
async def test_logout_no_cookie_no_body_still_204(client):
    # 어디에도 refresh 없음 → 그래도 204 (idempotent, enumeration 없음), 422 아님
    resp = await client.post("/auth/logout", json={})
    assert resp.status_code == 204
