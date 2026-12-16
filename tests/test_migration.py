"""phase3.ckpt1 #19 — Alembic migration이 실제 postgres에 인증 테이블을 만드는지 검증 (F1)"""
import os
import subprocess
import sys
from datetime import datetime, timezone

import pytest
from sqlalchemy import insert, inspect, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models import AuthIdentity, User


def _async_test_url() -> str:
    """테스트 DB 주소를 가져오기 위한 함수, 없으면 이 테스트를 skip"""
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL not set")
    return url


def _alembic(*args: str):
    """alembic CLI를 별도 프로세스로 실행하기 위한 함수 (예: _alembic("upgrade", "head")), 반환값: CompletedProcess"""
    _async_test_url()  # TEST_DATABASE_URL이 없으면 env.py가 DATABASE_URL(운영 주소)로 가므로 먼저 skip 확인
    # conftest가 .env를 os.environ에 올려 둠 → 그대로 넘겨 env.py가 TEST_DATABASE_URL을 보게 함
    # 현재 인터프리터로 실행(sys.executable -m alembic) → venv가 PATH에 활성화 안 돼 있어도 통과 (#29)
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        capture_output=True,
        text=True,
        cwd=os.path.dirname(os.path.dirname(__file__)),
        env=os.environ,
    )


async def _inspect(fn):
    """동기식 sqlalchemy inspect 콜백을 async engine으로 실제 DB에 실행하기 위한 함수, 반환값: 콜백 결과"""
    engine = create_async_engine(_async_test_url())
    async with engine.connect() as conn:
        result = await conn.run_sync(lambda sync_conn: fn(inspect(sync_conn)))
    await engine.dispose()
    return result


@pytest.fixture(scope="module", autouse=True)
def migrated_db():
    """이 모듈의 테스트 전에 테스트 DB를 최신 스키마(head)로 올려 두기 위한 fixture (모듈당 1회)"""
    # test마다 도는 정리(conftest _clean_db)가 현재 테이블들을 필요로 함 — 새로 만든 테스트 DB에서도
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr


@pytest.mark.asyncio
async def test_all_four_tables_created():
    """base까지 downgrade 후 head로 upgrade해 처음 4개 테이블이 생기는지 확인 (전체 체인 왕복)"""
    # _clean_db로 데이터가 빈 뒤에 실행됨: 옛 NOT NULL downgrade(b23f467001cb)는 id-only 사용자가
    # 생기기 전 기준이라 email NULL row가 있으면 실패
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
    """이메일 인증 migration(aa038b574ef1) 이전부터 있던 사용자가 upgrade 뒤에도 남고 미인증(NULL)인지 확인"""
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
    """56cb8b7f20a4: email 있는 구글·카카오 사용자만 인증 처리, local·네이버·email 없음은 그대로, 기존 인증 시각 유지"""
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
                    # 옛 schema에 없는 컬럼을 읽지 않도록 값을 준 컬럼만 INSERT
                    user_id = await session.scalar(insert(User).values(
                        username=name,
                        email=None if name == "id-only" else f"{name}@example.com",
                        email_verified_at=prior if name == "verified" else None,
                    ).returning(User.id))
                    session.add(AuthIdentity(user_id=user_id, provider=provider, provider_uid=name))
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
        # 이미 있던 계정은 로그인 차단과 자동 삭제 대상이 아님
        async with sessions() as session:
            assert set(await session.scalars(select(User.email_verification_required))) == {False}
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_clear_legacy_naver_emails():
    """f36c8d250b17: 비밀번호 없음·미인증·네이버 전용 사용자만 users.email을 비우고 identity email은 유지하는지 확인"""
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
                    user_id = await session.scalar(insert(User).values(
                        username=name, email=f"{name}@example.com",
                        password_hash=password_hash, email_verified_at=verified_at,
                    ).returning(User.id))
                    for provider in providers:
                        session.add(AuthIdentity(user_id=user_id, provider=provider, provider_uid=name,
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


async def test_cleanup_and_user_lookup_columns_are_indexed():
    """만료 row 삭제와 사용자별 refresh 조회에 쓰는 컬럼에 index가 있는지 확인"""
    def indexed(insp):
        """(테이블, index 컬럼) 쌍을 모으는 함수"""
        return {(t, tuple(ix["column_names"])) for t in insp.get_table_names() for ix in insp.get_indexes(t)}

    expected = {(t, ("expires_at",)) for t in (
        "refresh_tokens", "password_resets", "email_verifications", "oauth_states", "oauth_codes",
    )} | {("refresh_tokens", ("user_id",))}
    assert expected <= await _inspect(indexed)
    # 모델과 DB 스키마가 같아야 함
    check = _alembic("check")
    assert check.returncode == 0, check.stderr
