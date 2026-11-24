"""phase5.ckpt1 #12 — POST /auth/password/reset (F7).

Validates an unused, unexpired reset token (matched by sha256 hash), sets a new
argon2 password_hash on the user, marks the token used, returns 204. A reused
(already-used) or expired token returns 400. An unknown token returns 400.

Same local-app harness as the other phase5 tests.
"""
import asyncio
import hashlib
import secrets
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from fastapi import FastAPI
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
    return hashlib.sha256(raw.encode()).hexdigest()


@pytest_asyncio.fixture
async def factory():
    # DB isolation is handled centrally by the autouse _clean_db fixture (conftest).
    engine = make_engine(_async_test_url())
    sf = async_sessionmaker(engine, expire_on_commit=False)
    yield sf
    await engine.dispose()


@pytest_asyncio.fixture
async def client(factory):
    app = FastAPI()
    app.include_router(router)
    app.include_router(token_router)

    async def _override_session():
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


async def _make_user_with_token(factory, *, ttl_seconds=1800, used=False, email="reset@example.com", verified_at=None):
    """Create a user with a known old password and a reset token; return (email, raw_token)."""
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
    _, raw = await _make_user_with_token(factory, email=email, verified_at=verified_at)
    resp = await client.post("/auth/password/reset", json={"token": raw, "new_password": "BrandNew1!"})
    assert resp.status_code == 204
    async with factory() as s:
        user = (await s.execute(select(User).where(User.email == email))).scalar_one()
        row = (await s.execute(select(PasswordReset).where(PasswordReset.user_id == user.id))).scalar_one()
    # New password verifies, old one no longer does, token marked used.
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
    # Replaying the now-used token must fail.
    second = await client.post("/auth/password/reset", json={"token": raw, "new_password": "Another1!"})
    assert second.status_code == 400


@pytest.mark.asyncio
async def test_reset_expired_token_returns_400(client, factory):
    email, raw = await _make_user_with_token(factory, ttl_seconds=-1)  # already expired
    resp = await client.post("/auth/password/reset", json={"token": raw, "new_password": "BrandNew1!"})
    assert resp.status_code == 400
    # Password must be unchanged.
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
    email, raw = await _make_user_with_token(factory)
    async with factory() as s:
        user_id = await s.scalar(select(User.id).where(User.email == email))

    async with factory() as resetting:
        consume = resetting.scalar
        concurrent_token = None

        async def issue_after_consume(*args, **kwargs):
            nonlocal concurrent_token
            result = await consume(*args, **kwargs)
            if concurrent_token is None:
                async with factory() as issuer:
                    concurrent_token = await issue_refresh(issuer, user_id)
            return result

        monkeypatch.setattr(resetting, "scalar", issue_after_consume)
        await reset(ResetIn(token=raw, new_password=secrets.token_urlsafe()), resetting)

    assert concurrent_token
    response = await client.post("/auth/token/refresh", json={"refresh_token": concurrent_token})
    assert response.status_code == 401


async def test_reset_revokes_successor_committed_while_revoke_waits(client, factory, monkeypatch):
    email, raw = await _make_user_with_token(factory)
    async with factory() as rotating:
        user_id = await rotating.scalar(select(User.id).where(User.email == email))
        prior = await issue_refresh(rotating, user_id)
        commit = rotating.commit
        monkeypatch.setattr(rotating, "commit", rotating.flush)  # keep the rotation's row lock
        successor = await rotate_refresh(rotating, prior)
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
    """#15 regression — single-use TOCTOU. A reset token must be consumable by
    EXACTLY ONE concurrent request. The old SELECT→check used→UPDATE let N
    concurrent resets all read used=false and all apply, consuming one single-use
    token N times (account-takeover surface).

    REAL cross-connection concurrency: a pooled engine gives each concurrent
    httpx request a DISTINCT postgres backend (in-process ASGITransport over one
    shared session is structurally blind to the race). Asserts exactly 1×204,
    N-1×400, ZERO 500s, and the password is applied (winner only).
    """
    N = 12
    email, raw = await _make_user_with_token(factory)

    # Pooled engine → distinct connections per concurrent request (real race).
    engine = create_async_engine(_async_test_url(), pool_size=N + 2, max_overflow=4)
    sf = async_sessionmaker(engine, expire_on_commit=False)
    app = FastAPI()
    app.include_router(router)

    async def _override_session():
        async with sf() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            async def attempt():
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

    # The winner's password change is applied exactly once and the token is burned.
    async with factory() as s:
        user = (await s.execute(select(User).where(User.email == email))).scalar_one()
        row = (await s.execute(select(PasswordReset).where(PasswordReset.user_id == user.id))).scalar_one()
    assert verify_password("BrandNew1!", user.password_hash)
    assert row.used is True
