"""phase5.ckpt1 #12 — POST /auth/password/reset 검증 (F7)"""
import asyncio
import hashlib
import secrets
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db import get_session, make_engine
from app.models import PasswordReset, User
from app.refresh import issue_refresh, rotate_refresh
from app.routes.auth_reset import ResetIn, reset, router
from app.routes.auth_token import router as token_router
from app.security.hashing import hash_password, verify_password
from tests.test_migration import _async_test_url


def _hash(raw: str) -> str:
    """토큰 원문을 sha256 hex로 바꾸는 함수 (app과 같은 계산으로 DB row를 직접 만들기 위해)"""
    return hashlib.sha256(raw.encode()).hexdigest()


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
    """auth_reset + auth_token 라우터를 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
    app = FastAPI()
    app.include_router(router)
    app.include_router(token_router)

    async def _override_session():
        """운영 get_session 대신 테스트 DB 세션을 주는 의존성 함수"""
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


async def _make_user_with_token(factory, *, ttl_seconds=1800, used=False, email="reset@example.com", verified_at=None):
    """옛 비밀번호를 아는 사용자와 재설정 토큰을 DB에 만들기 위한 함수, 반환값: (email, 토큰 원문)"""
    raw_token = uuid.uuid4().hex + uuid.uuid4().hex
    async with factory() as s:
        user = User(email=email, username=f"u-{uuid.uuid4().hex[:8]}",
                    password_hash=hash_password("OldPass1!"), email_verified_at=verified_at)
        s.add(user)
        await s.flush()
        s.add(PasswordReset(
            token_hash=_hash(raw_token),
            user_id=user.id,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds),
            used=used,
        ))
        await s.commit()
    return email, raw_token


@pytest.mark.asyncio
@pytest.mark.parametrize(("email", "verified_at"), [
    ("reset@example.com", None),
    ("reset@example.com", datetime(2025, 1, 1, tzinfo=timezone.utc)),
    (None, None),
])
async def test_reset_valid_token_sets_password_and_returns_204(client, factory, email, verified_at):
    """정상 재설정 + 이메일 인증 처리 규칙을 세 경우(미인증 email, 인증된 email, email 없음)로 확인"""
    _, raw = await _make_user_with_token(factory, email=email, verified_at=verified_at)
    resp = await client.post("/auth/password/reset", json={"token": raw, "new_password": "BrandNew1!"})
    assert resp.status_code == 204
    async with factory() as s:
        user = (await s.execute(select(User).where(User.email == email))).scalar_one()
        row = (await s.execute(select(PasswordReset).where(PasswordReset.user_id == user.id))).scalar_one()
    # 새 비밀번호는 맞고, 옛 비밀번호는 더 이상 안 맞고, 토큰은 used
    assert verify_password("BrandNew1!", user.password_hash)
    assert not verify_password("OldPass1!", user.password_hash)
    assert user.password_hash.startswith("$argon2")
    assert row.used is True
    if email and verified_at is None:
        assert user.email_verified_at is not None
    else:
        assert user.email_verified_at == verified_at


@pytest.mark.asyncio
async def test_reset_reused_token_returns_400(client, factory):
    email, raw = await _make_user_with_token(factory)
    first = await client.post("/auth/password/reset", json={"token": raw, "new_password": "BrandNew1!"})
    assert first.status_code == 204
    # 이미 사용된 토큰을 다시 쓰면 실패해야 함
    second = await client.post("/auth/password/reset", json={"token": raw, "new_password": "Another1!"})
    assert second.status_code == 400


@pytest.mark.asyncio
async def test_reset_expired_token_returns_400(client, factory):
    email, raw = await _make_user_with_token(factory, ttl_seconds=-1)  # 이미 만료
    resp = await client.post("/auth/password/reset", json={"token": raw, "new_password": "BrandNew1!"})
    assert resp.status_code == 400
    # 비밀번호는 그대로여야 함
    async with factory() as s:
        user = (await s.execute(select(User).where(User.email == email))).scalar_one()
    assert verify_password("OldPass1!", user.password_hash)


@pytest.mark.asyncio
async def test_reset_already_used_token_returns_400(client, factory):
    email, raw = await _make_user_with_token(factory, used=True)
    resp = await client.post("/auth/password/reset", json={"token": raw, "new_password": "BrandNew1!"})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_reset_unknown_token_returns_400(client):
    resp = await client.post("/auth/password/reset", json={"token": "no-such-token", "new_password": "BrandNew1!"})
    assert resp.status_code == 400


@pytest.mark.parametrize(("invalid_length", "valid_length"), [(7, 8), (129, 128)])
async def test_reset_password_length_checked_before_consume(client, factory, invalid_length, valid_length):
    """비밀번호 길이 위반(7자·129자)은 422로 끝나고 토큰은 소비되지 않아, 이어서 유효 길이로 재설정 가능한지 확인"""
    _, raw = await _make_user_with_token(factory)
    password = secrets.token_hex(65)
    invalid = await client.post("/auth/password/reset", json={
        "token": raw, "new_password": password[:invalid_length],
    })
    assert invalid.status_code == 422
    async with factory() as s:
        assert (await s.scalars(select(PasswordReset.used))).one() is False
    valid = await client.post("/auth/password/reset", json={
        "token": raw, "new_password": password[:valid_length],
    })
    assert valid.status_code == 204


async def test_reset_revokes_all_sessions_for_its_user(client, factory):
    email, raw = await _make_user_with_token(factory)
    async with factory() as s:
        user_id = await s.scalar(select(User.id).where(User.email == email))
        first = await issue_refresh(s, user_id)
        second = await issue_refresh(s, user_id)
        other = User(email="other@example.com")
        s.add(other)
        await s.flush()
        unrelated = await issue_refresh(s, other.id)

    response = await client.post("/auth/password/reset", json={
        "token": raw, "new_password": secrets.token_urlsafe(),
    })
    assert response.status_code == 204
    for token in (first, second):
        response = await client.post("/auth/token/refresh", json={"refresh_token": token})
        assert response.status_code == 401
    response = await client.post("/auth/token/refresh", json={"refresh_token": unrelated})
    assert response.status_code == 200


async def test_reset_revokes_session_issued_during_reset(client, factory, monkeypatch):
    """토큰 소비 직후(revoke 전) 다른 연결이 발급한 refresh도 재설정이 revoke하는지 확인"""
    email, raw = await _make_user_with_token(factory)
    async with factory() as s:
        user_id = await s.scalar(select(User.id).where(User.email == email))

    async with factory() as resetting:
        consume = resetting.scalar
        concurrent_token = None

        async def issue_after_consume(*args, **kwargs):
            """원래 scalar를 실행한 뒤, 첫 호출 때만 다른 연결로 refresh를 발급하는 감싼 함수"""
            nonlocal concurrent_token
            result = await consume(*args, **kwargs)
            if concurrent_token is None:
                async with factory() as issuer:
                    concurrent_token = await issue_refresh(issuer, user_id)
            return result

        monkeypatch.setattr(resetting, "scalar", issue_after_consume)
        request = Request({"type": "http", "client": ("127.0.0.1", 0)})
        await reset(request, ResetIn(token=raw, new_password=secrets.token_urlsafe()), resetting)

    assert concurrent_token
    response = await client.post("/auth/token/refresh", json={"refresh_token": concurrent_token})
    assert response.status_code == 401


async def test_reset_revokes_successor_committed_while_revoke_waits(client, factory, monkeypatch):
    """reset의 revoke UPDATE가 rotation의 row lock을 기다리는 사이 commit된 후속 토큰도 revoke되는지 확인"""
    email, raw = await _make_user_with_token(factory)
    async with factory() as rotating:
        user_id = await rotating.scalar(select(User.id).where(User.email == email))
        prior = await issue_refresh(rotating, user_id)
        commit = rotating.commit
        monkeypatch.setattr(rotating, "commit", rotating.flush)  # commit 대신 flush → rotation의 row lock 유지
        successor = await rotate_refresh(rotating, prior)
        # 이 연결(rotating)이 막고 있는 다른 backend가 있는지 = reset이 lock 대기 중인지
        waiting = text("""
            SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted
                           AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))
        """)
        reset_request = asyncio.create_task(client.post("/auth/password/reset", json={
            "token": raw, "new_password": secrets.token_urlsafe(),
        }))
        try:
            async with asyncio.timeout(5):
                while not await rotating.scalar(waiting):
                    await asyncio.sleep(0.01)
        finally:
            await commit()
            result = await reset_request
    assert result.status_code == 204
    refreshed = await client.post("/auth/token/refresh", json={"refresh_token": successor})
    assert refreshed.status_code == 401


@pytest.mark.asyncio
async def test_concurrent_reset_consumes_token_exactly_once(factory):
    """#15 회귀 — 재설정 토큰은 동시 요청 중 정확히 하나만 소비하는지 확인 (TOCTOU)"""
    N = 12
    email, raw = await _make_user_with_token(factory)

    # pool engine → 동시 요청마다 다른 연결 (실제 race), 세션 하나를 공유하면 race가 안 보임
    # 옛 방식(SELECT → used 확인 → UPDATE)은 N개가 모두 used=false를 읽어 토큰 하나가 N번 소비됐음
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
                """같은 토큰으로 재설정을 한 번 요청하고 status code를 돌려주는 함수"""
                r = await ac.post(
                    "/auth/password/reset",
                    json={"token": raw, "new_password": "BrandNew1!"},
                )
                return r.status_code

            codes = await asyncio.gather(*[attempt() for _ in range(N)])
    finally:
        await engine.dispose()

    cnt = Counter(codes)
    assert cnt.get(500, 0) == 0, f"server error under concurrency (TOCTOU/deadlock leak): {dict(cnt)}"
    assert cnt.get(204, 0) == 1, f"single-use token consumed != once: {dict(cnt)}"
    assert cnt.get(400, 0) == N - 1, f"expected {N-1}×400, got {dict(cnt)}"

    # 이긴 요청의 비밀번호 변경이 정확히 한 번 적용되고 토큰은 소비됨
    async with factory() as s:
        user = (await s.execute(select(User).where(User.email == email))).scalar_one()
        row = (await s.execute(select(PasswordReset).where(PasswordReset.user_id == user.id))).scalar_one()
    assert verify_password("BrandNew1!", user.password_hash)
    assert row.used is True


async def test_overlapping_resets_change_only_the_token_owner(client, factory):
    """첫 재설정이 DB를 기다리는 동안 다른 재설정이 먼저 끝나도, 그 뒤까지 토큰 주인의 비밀번호만 바뀌는지 확인"""
    # SQLAlchemy는 같은 문장의 첫 실행이 끝나기 전에 온 두 번째 실행의 결과 열 위치를 잘못 계산해 캐시할 수 있음
    # → user_id 대신 password_resets.id가 반환되면 그 번호의 다른 사용자 비밀번호가 바뀜
    users = {}
    for name in ("waiting", "overtaking", "later"):
        email, raw = await _make_user_with_token(factory, email=f"{name}@example.com")
        users[name] = (email, raw)
    passwords = {name: f"BrandNew-{n}!" for n, name in enumerate(users)}
    # 토큰 row 번호가 우연히 주인의 번호와 같으면 문제가 가려짐
    async with factory() as s:
        await s.execute(text("UPDATE password_resets SET id = id + 1000000"))
        await s.commit()

    def reset_password(name):
        """그 사용자의 토큰으로 재설정하는 요청을 만드는 함수"""
        return client.post("/auth/password/reset", json={"token": users[name][1], "new_password": passwords[name]})

    async with factory() as blocking:
        await blocking.execute(
            select(PasswordReset).where(PasswordReset.token_hash == _hash(users["waiting"][1])).with_for_update()
        )
        waiting = asyncio.create_task(reset_password("waiting"))
        async with asyncio.timeout(5), factory() as s:
            while not await s.scalar(text("SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted)")):
                await asyncio.sleep(0.01)
        await reset_password("overtaking")
    await waiting
    await reset_password("later")

    async with factory() as s:
        hashes = dict((await s.execute(select(User.email, User.password_hash))).all())
    changed = {name: verify_password(passwords[name], hashes[email]) for name, (email, _) in users.items()}
    assert changed == {"waiting": True, "overtaking": True, "later": True}


async def test_successful_reset_is_logged(client, factory, security_events):
    email, raw = await _make_user_with_token(factory)
    async with factory() as s:
        user_id = await s.scalar(select(User.id).where(User.email == email))
    body = {"token": raw, "new_password": secrets.token_urlsafe()}
    assert (await client.post("/auth/password/reset", json=body)).status_code == 204
    assert (await client.post("/auth/password/reset", json=body)).status_code == 400  # 이미 쓴 토큰
    assert [(e["event"], e["user_id"]) for e in security_events] == [("password_reset", user_id)]


async def test_token_revoked_by_reset_is_not_logged_as_reuse(client, factory, security_events):
    """재설정으로 끊긴 세션의 토큰을 다른 기기가 갱신해도 재사용으로 기록하지 않는지 확인"""
    email, raw = await _make_user_with_token(factory)
    async with factory() as s:
        refresh = await issue_refresh(s, await s.scalar(select(User.id).where(User.email == email)))
    body = {"token": raw, "new_password": secrets.token_urlsafe()}
    assert (await client.post("/auth/password/reset", json=body)).status_code == 204
    assert (await client.post("/auth/token/refresh", json={"refresh_token": refresh})).status_code == 401
    assert [e["event"] for e in security_events] == ["password_reset"]
