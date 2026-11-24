"""phase3.ckpt1 #19 — Alembic migration builds the four tables on live postgres (F1).

Runs `alembic upgrade head` against TEST_DATABASE_URL (host-facing, option A) then
inspects the real database for the tables and their constraints. The migration is
brought to a clean base first so the test is repeatable against the persistent DB.
Inspection uses the async engine via run_sync — the project ships only asyncpg.
"""
import os
import subprocess
import sys
from datetime import datetime, timezone

import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models import AuthIdentity, User


def _async_test_url() -> str:
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL not set")
    return url


def _alembic(*args: str):
    _async_test_url()  # env.py falls back to DATABASE_URL if TEST_DATABASE_URL is absent.
    # conftest loaded .env into os.environ; pass it through so env.py sees TEST_DATABASE_URL.
    # Invoke via the current interpreter (sys.executable -m alembic) so the test
    # passes even when the venv isn't activated on PATH (#29).
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        capture_output=True,
        text=True,
        cwd=os.path.dirname(os.path.dirname(__file__)),
        env=os.environ,
    )


async def _inspect(fn):
    """Run a sync sqlalchemy inspect callback against the live DB via the async engine."""
    engine = create_async_engine(_async_test_url())
    async with engine.connect() as conn:
        result = await conn.run_sync(lambda sync_conn: fn(inspect(sync_conn)))
    await engine.dispose()
    return result


@pytest.fixture(scope="module", autouse=True)
def migrated_db():
    # The per-test cleanup needs the current tables, even on a fresh test DB.
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr


@pytest.mark.asyncio
async def test_all_four_tables_created():
    # Run after _clean_db: the historical NOT NULL downgrade predates id-only users.
    down = _alembic("downgrade", "base")
    assert down.returncode == 0, down.stderr
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr
    tables = set(await _inspect(lambda insp: insp.get_table_names()))
    assert {"users", "auth_identities", "refresh_tokens", "password_resets"} <= tables


@pytest.mark.asyncio
async def test_users_unique_constraints():
    unique_cols = await _inspect(
        lambda insp: {tuple(uc["column_names"]) for uc in insp.get_unique_constraints("users")}
    )
    index_cols = await _inspect(
        lambda insp: {tuple(ix["column_names"]) for ix in insp.get_indexes("users") if ix["unique"]}
    )
    all_unique = unique_cols | index_cols
    assert ("email",) in all_unique
    assert ("username",) in all_unique


@pytest.mark.asyncio
async def test_auth_identities_composite_unique_and_fk():
    unique_cols = await _inspect(
        lambda insp: {
            tuple(uc["column_names"]) for uc in insp.get_unique_constraints("auth_identities")
        }
    )
    assert ("provider", "provider_uid") in unique_cols
    fk_tables = await _inspect(
        lambda insp: {fk["referred_table"] for fk in insp.get_foreign_keys("auth_identities")}
    )
    assert "users" in fk_tables


@pytest.mark.asyncio
async def test_refresh_tokens_has_chain_id_and_fk():
    cols = await _inspect(lambda insp: {c["name"] for c in insp.get_columns("refresh_tokens")})
    assert "chain_id" in cols
    fk_tables = await _inspect(
        lambda insp: {fk["referred_table"] for fk in insp.get_foreign_keys("refresh_tokens")}
    )
    assert "users" in fk_tables


@pytest.mark.asyncio
async def test_password_resets_fk():
    fk_tables = await _inspect(
        lambda insp: {fk["referred_table"] for fk in insp.get_foreign_keys("password_resets")}
    )
    assert "users" in fk_tables


@pytest.mark.asyncio
async def test_email_verification_migration_preserves_existing_user():
    down = _alembic("downgrade", "b23f467001cb")
    assert down.returncode == 0, down.stderr
    engine = create_async_engine(_async_test_url())
    try:
        try:
            assert "email_verifications" not in await _inspect(lambda i: i.get_table_names())
            assert "email_verified_at" not in await _inspect(
                lambda i: [c["name"] for c in i.get_columns("users")]
            )
            async with engine.begin() as conn:
                await conn.execute(text("INSERT INTO users (email) VALUES ('legacy@example.com')"))
        finally:
            up = _alembic("upgrade", "head")
            assert up.returncode == 0, up.stderr

        async with engine.connect() as conn:
            result = await conn.execute(text(
                "SELECT email_verified_at FROM users WHERE email = 'legacy@example.com'"
            ))
            assert result.scalar_one() is None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_email_verification_schema():
    user_columns = await _inspect(lambda i: {c["name"]: c for c in i.get_columns("users")})
    assert user_columns["email_verified_at"]["type"].timezone
    assert user_columns["email_verified_at"]["nullable"]
    columns = await _inspect(lambda i: {c["name"]: c for c in i.get_columns("email_verifications")})
    assert set(columns) == {"id", "token_hash", "user_id", "expires_at", "used"}
    assert columns["expires_at"]["type"].timezone
    assert ["token_hash"] in await _inspect(
        lambda i: [c["column_names"] for c in i.get_unique_constraints("email_verifications")]
    )
    fks = await _inspect(lambda i: i.get_foreign_keys("email_verifications"))
    assert any(fk["constrained_columns"] == ["user_id"] and fk["referred_table"] == "users"
               and fk["referred_columns"] == ["id"] for fk in fks)


@pytest.mark.asyncio
async def test_backfill_provider_verified_emails():
    down = _alembic("downgrade", "aa038b574ef1")
    assert down.returncode == 0, down.stderr
    engine = create_async_engine(_async_test_url())
    sessions = async_sessionmaker(engine)
    prior = datetime(2025, 1, 1, tzinfo=timezone.utc)
    try:
        try:
            async with sessions.begin() as session:
                for name, provider in [
                    ("local", "local"), ("naver", "naver"), ("google", "google"),
                    ("kakao", "kakao"), ("id-only", "kakao"), ("verified", "google"),
                ]:
                    user = User(
                        username=name,
                        email=None if name == "id-only" else f"{name}@example.com",
                        email_verified_at=prior if name == "verified" else None,
                    )
                    session.add(user)
                    await session.flush()
                    session.add(AuthIdentity(user_id=user.id, provider=provider, provider_uid=name))
        finally:
            up = _alembic("upgrade", "head")
            assert up.returncode == 0, up.stderr

        async with sessions() as session:
            rows = await session.execute(select(User.username, User.email_verified_at))
            times = dict(rows.all())
        assert set(times) == {"local", "naver", "google", "kakao", "id-only", "verified"}
        assert times["google"] is not None and times["kakao"] is not None
        assert times["local"] is times["naver"] is times["id-only"] is None
        assert times["verified"] == prior
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_clear_legacy_naver_emails():
    down = _alembic("downgrade", "a7bd24c390e1")
    assert down.returncode == 0, down.stderr
    engine = create_async_engine(_async_test_url())
    sessions = async_sessionmaker(engine)
    prior = datetime(2025, 1, 1, tzinfo=timezone.utc)
    accounts = [
        ("legacy", ["naver"], None, None),
        ("password", ["naver"], "test-hash", None),
        ("verified", ["naver"], None, prior),
        ("mixed", ["naver", "kakao"], None, None),
        ("kakao", ["kakao"], None, None),
        ("local", ["local"], "test-hash", None),
        ("unlinked", [], None, None),
    ]
    try:
        try:
            async with sessions.begin() as session:
                for name, providers, password_hash, verified_at in accounts:
                    user = User(username=name, email=f"{name}@example.com",
                                password_hash=password_hash, email_verified_at=verified_at)
                    session.add(user)
                    await session.flush()
                    for provider in providers:
                        session.add(AuthIdentity(user_id=user.id, provider=provider, provider_uid=name,
                                                 email=f"contact-{name}@example.com"))
        finally:
            up = _alembic("upgrade", "head")
            assert up.returncode == 0, up.stderr

        async with sessions() as session:
            users = await session.execute(select(User.username, User.email, User.password_hash, User.email_verified_at))
            assert set(users) == {
                (name, None if name == "legacy" else f"{name}@example.com", password_hash, verified_at)
                for name, _, password_hash, verified_at in accounts
            }
            identities = await session.execute(select(AuthIdentity.provider, AuthIdentity.provider_uid, AuthIdentity.email))
            assert set(identities) == {
                (provider, name, f"contact-{name}@example.com")
                for name, providers, _, _ in accounts for provider in providers
            }
    finally:
        await engine.dispose()
