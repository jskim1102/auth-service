"""phase4.ckpt3 #4 — POST /auth/token/refresh 검증 (F5)"""
import asyncio
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import RefreshToken, User
from app.refresh import RefreshError, _hash, issue_refresh, rotate_refresh
from app.routes.auth_token import router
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
    """auth_token 라우터만 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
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
async def test_refresh_from_body_returns_new_tokens(client, factory, user):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    resp = await client.post("/auth/token/refresh", json={"refresh_token": raw})
    assert resp.status_code == 200
    assert list(resp.json()) == ["access_token"]
    assert resp.cookies.get("refresh_token") not in (None, raw)  # 새 토큰으로 rotation됨


@pytest.mark.asyncio
async def test_refresh_replaces_the_old_root_path_cookie(client, factory, user):
    """이전 버전이 '/' 경로로 준 쿠키가 남아 있어도 세션이 이어지고, 쿠키가 둘로 늘지 않는지 확인"""
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    client.base_url = "https://auth.example"  # Secure 쿠키를 되돌려 보내기 위함
    client.cookies.set("refresh_token", raw, domain="auth.example", path="/")

    for _ in range(2):  # 옛 쿠키로 한 번, 새 쿠키로 한 번
        assert (await client.post("/auth/token/refresh")).status_code == 200
        cookie, = client.cookies.jar
        assert (cookie.path, cookie.secure, cookie.has_nonstandard_attr("HttpOnly")) == ("/auth", True, True)
        assert cookie.value != raw


@pytest.mark.asyncio
async def test_refresh_from_cookie_when_no_body(client, factory, user):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    client.cookies.set("refresh_token", raw)  # 클라이언트에 설정 (요청별 cookies= 인자는 deprecated)
    resp = await client.post("/auth/token/refresh", json={})
    assert resp.status_code == 200
    assert resp.json()["access_token"]


@pytest.mark.asyncio
async def test_refresh_from_cookie_no_body_at_all(client, factory, user):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    client.cookies.set("refresh_token", raw)  # 클라이언트에 설정 (요청별 cookies= 인자는 deprecated)
    resp = await client.post("/auth/token/refresh")  # body 자체가 없음 (json= 없음)
    assert resp.status_code == 200
    assert resp.cookies.get("refresh_token") not in (None, raw)  # 새 토큰으로 rotation됨


@pytest.mark.asyncio
async def test_refresh_access_token_belongs_to_user(client, factory, user):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    resp = await client.post("/auth/token/refresh", json={"refresh_token": raw})
    claims = verify_access(resp.json()["access_token"])
    assert claims["sub"] == str(user.id)


@pytest.mark.asyncio
async def test_refresh_old_token_now_revoked(client, factory, user):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
    await client.post("/auth/token/refresh", json={"refresh_token": raw})
    old = await _row(factory, raw)
    assert old.revoked is True


@pytest.mark.asyncio
async def test_refresh_expired_returns_401(client, factory, user):
    async with factory() as s:
        raw = await issue_refresh(s, user.id, ttl_seconds=-1)  # 이미 만료
    resp = await client.post("/auth/token/refresh", json={"refresh_token": raw})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_refresh_reuse_returns_401_and_burns_chain(client, factory, user):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
        chain_id = (
            await s.execute(
                select(RefreshToken.chain_id).where(RefreshToken.token_hash == _hash(raw))
            )
        ).scalar_one()
    # 첫 rotation 성공 → raw는 revoke, chain에 자식 토큰 생김
    first = await client.post("/auth/token/refresh", json={"refresh_token": raw})
    assert first.status_code == 200
    # revoke된 raw 재사용 → 재사용/탈취: 401 + chain 전체 revoke
    reuse = await client.post("/auth/token/refresh", json={"refresh_token": raw})
    assert reuse.status_code == 401
    async with factory() as s:
        rows = (
            await s.execute(
                select(RefreshToken).where(RefreshToken.chain_id == chain_id)
            )
        ).scalars().all()
    assert rows  # chain 존재
    assert all(r.revoked for r in rows)  # chain 전체 revoke (F4)


@pytest.mark.asyncio
async def test_refresh_no_token_at_all_returns_401(client):
    resp = await client.post("/auth/token/refresh", json={})
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_concurrent_reuse_burn_never_raises_dbapi_deadlock(factory, user):
    """#10 회귀 — 동시 재사용 중 chain revoke가 deadlock 에러(→500)가 아니라 RefreshError(→401)로 끝나는지 확인"""

    # chain 전체 UPDATE가 연결마다 row lock을 엇갈리게 잡으면 deadlock 가능 → task마다 별도 DB 연결 사용
    # 타이밍 의존이라 여러 round 반복 (리뷰어 관찰 약 1/10)
    ROUNDS, FANOUT = 10, 12
    for _ in range(ROUNDS):
        # round마다 새 chain: 부모 하나 + rotation된 자식 여러 개
        # 이어서 부모를 revoke → 아래 재사용은 전부 "revoke된 토큰의 재사용"
        async with factory() as s:
            raw = await issue_refresh(s, user.id)
            chain_id = (
                await s.execute(
                    select(RefreshToken.chain_id).where(RefreshToken.token_hash == _hash(raw))
                )
            ).scalar_one()
            # 형제 토큰을 여러 개 둬 chain revoke UPDATE가 여러 row를 건드리게 함
            # (row 하나짜리 revoke는 여러 row짜리처럼 deadlock 날 수 없음)
            for _ in range(5):
                await issue_refresh(s, user.id, chain_id=chain_id)
        # 첫 rotation이 `raw`를 revoke → 이제 모든 동시 재사용은 reuse
        async with factory() as s0:
            await rotate_refresh(s0, raw)

        async def replay_reuse():
            """revoke된 raw로 rotation을 시도하고 결과 종류를 문자열로 돌려주는 함수"""
            async with factory() as s:  # 자기 연결
                try:
                    await rotate_refresh(s, raw)
                    return "rotated"  # revoke된 토큰이면 절대 나오면 안 됨
                except RefreshError:
                    return "refresh_error"  # 계약상 재사용 신호 (→401)
                except DBAPIError as exc:
                    # deadlock·serialization 에러가 새어 나옴 = #10 결함 (→500)
                    return f"dbapi:{getattr(exc.orig, 'sqlstate', '?')}"

        results = await asyncio.gather(*[replay_reuse() for _ in range(FANOUT)])
        leaked = [r for r in results if isinstance(r, str) and r.startswith("dbapi:")]
        assert not leaked, f"deadlock/serialization error leaked (→500 not 401): {leaked}"
        # 재사용으로 유효한 자식이 생기면 안 됨
        assert "rotated" not in results
        # chain은 끝에 전부 revoke돼 있어야 함 (idempotent revoke 완료)
        async with factory() as s:
            rows = (
                await s.execute(
                    select(RefreshToken).where(RefreshToken.chain_id == chain_id)
                )
            ).scalars().all()
        assert all(r.revoked for r in rows)


async def test_reuse_revokes_successor_committed_while_revoke_waits(factory, user, monkeypatch):
    """chain revoke가 rotation의 row lock을 기다리는 사이 commit된 후속 토큰도 revoke되는지 확인"""
    async with factory() as s:
        first = await issue_refresh(s, user.id)
        second = await rotate_refresh(s, first)

    async def replay_first():
        """이미 교체된 첫 토큰을 다시 제시하는 함수"""
        async with factory() as s:
            with pytest.raises(RefreshError):
                await rotate_refresh(s, first)

    async with factory() as rotating:
        commit = rotating.commit
        monkeypatch.setattr(rotating, "commit", rotating.flush)  # commit 대신 flush → rotation의 row lock 유지
        successor = await rotate_refresh(rotating, second)
        # 이 연결(rotating)이 막고 있는 다른 backend가 있는지 = chain revoke가 lock 대기 중인지
        waiting = text("""
            SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted
                           AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))
        """)
        replay = asyncio.create_task(replay_first())
        try:
            async with asyncio.timeout(5):
                while not await rotating.scalar(waiting):
                    await asyncio.sleep(0.01)
        finally:
            await commit()
            await replay

    assert (await _row(factory, successor)).revoked is True


async def test_reuse_stays_refresh_error_when_chain_revoke_fails(factory, user):
    """재사용 감지 중 chain revoke가 DB 에러로 실패해도 RefreshError(→401)인지 확인"""
    async with factory() as blocking, factory() as s:
        first = await issue_refresh(blocking, user.id)
        await rotate_refresh(blocking, first)
        await blocking.execute(select(RefreshToken).with_for_update())
        await s.execute(text("SET lock_timeout = '100ms'"))
        await s.commit()
        with pytest.raises(RefreshError):
            await rotate_refresh(s, first)


async def test_reuse_is_logged_once_while_session_is_alive(client, factory, user, security_events):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
        await rotate_refresh(s, raw)
    # 첫 재사용이 세션을 끊음 → 두 번째부터는 이미 끝난 세션의 토큰
    for _ in range(2):
        assert (await client.post("/auth/token/refresh", json={"refresh_token": raw})).status_code == 401
    assert [(e["event"], e["user_id"]) for e in security_events] == [("refresh_reuse", user.id)]


async def test_reuse_after_session_expired_is_not_logged(client, factory, user, security_events):
    async with factory() as s:
        raw = await issue_refresh(s, user.id)
        await rotate_refresh(s, raw)
        await s.execute(update(RefreshToken).values(expires_at=func.now()))
        await s.commit()
    assert (await client.post("/auth/token/refresh", json={"refresh_token": raw})).status_code == 401
    assert security_events == []


async def test_unknown_or_expired_token_is_not_logged_as_reuse(client, factory, user, security_events):
    async with factory() as s:
        expired = await issue_refresh(s, user.id, ttl_seconds=-1)
    for raw in ("not-a-real-token", expired):
        assert (await client.post("/auth/token/refresh", json={"refresh_token": raw})).status_code == 401
    assert security_events == []
