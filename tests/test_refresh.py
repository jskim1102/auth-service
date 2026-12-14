"""phase3.ckpt2 #21 — refresh token rotation + reuse detection 검증 (F4, 보안 핵심)"""
import asyncio
import hashlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import make_engine
from app.models import RefreshToken, User
from app.refresh import issue_refresh, rotate_refresh, RefreshError
from tests.test_migration import _async_test_url


@pytest_asyncio.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    # session factory를 노출 → 동시성 테스트에서 병렬 task마다 자기 세션을 줄 수 있음
    # (async 세션은 task 간에 공유하면 안전하지 않음)
    # DB 격리는 conftest의 autouse _clean_db fixture가 한곳에서 처리
    engine = make_engine(_async_test_url())
    sf = async_sessionmaker(engine, expire_on_commit=False)
    yield sf
    await engine.dispose()


@pytest_asyncio.fixture
async def session(factory):
    """테스트 하나 동안 쓸 세션 하나를 열어 주는 fixture"""
    async with factory() as s:
        yield s


@pytest_asyncio.fixture
async def user(session):
    """refresh 발급 대상이 될 사용자 하나를 DB에 넣어 두는 fixture"""
    # 실행마다 고유 email → users.email unique 제약과 충돌하지 않음
    u = User(email=f"u-{uuid.uuid4().hex[:12]}@e.com")
    session.add(u)
    await session.commit()
    await session.refresh(u)
    return u


async def _row_for(session, raw_token):
    """토큰 원문을 해시해 refresh_tokens row를 조회하기 위한 함수, 없으면 None"""
    h = hashlib.sha256(raw_token.encode()).hexdigest()
    return (
        await session.execute(select(RefreshToken).where(RefreshToken.token_hash == h))
    ).scalar_one_or_none()


@pytest.mark.asyncio
async def test_issue_stores_sha256_not_plaintext(session, user):
    raw = await issue_refresh(session, user.id)
    # 원문은 DB에 절대 없어야 함, sha256 해시만
    row = await _row_for(session, raw)
    assert row is not None
    assert row.token_hash == hashlib.sha256(raw.encode()).hexdigest()
    assert row.token_hash != raw
    plain = (
        await session.execute(select(RefreshToken).where(RefreshToken.token_hash == raw))
    ).scalar_one_or_none()
    assert plain is None


@pytest.mark.asyncio
async def test_rotate_revokes_old_issues_new_same_chain(session, user):
    raw1 = await issue_refresh(session, user.id)
    row1 = await _row_for(session, raw1)
    raw2 = await rotate_refresh(session, raw1)
    row1b = await _row_for(session, raw1)
    row2 = await _row_for(session, raw2)
    assert row1b.revoked is True            # 이전 토큰 revoke
    assert row2.revoked is False            # 새 토큰 유효
    assert row2.chain_id == row1.chain_id   # 같은 rotation family
    assert raw2 != raw1


@pytest.mark.asyncio
async def test_reuse_of_revoked_revokes_whole_chain_and_raises(session, user):
    raw1 = await issue_refresh(session, user.id)
    chain_id = (await _row_for(session, raw1)).chain_id
    raw2 = await rotate_refresh(session, raw1)   # raw1은 revoke, raw2는 유효
    # 공격자가 이미 revoke된 raw1을 재사용 → 탈취 대응
    with pytest.raises(RefreshError):
        await rotate_refresh(session, raw1)
    # chain 전체(아직 유효하던 raw2 포함)가 revoke돼야 함
    rows = (
        await session.execute(
            select(RefreshToken).where(RefreshToken.chain_id == chain_id)
        )
    ).scalars().all()
    assert all(r.revoked for r in rows)


@pytest.mark.asyncio
async def test_reuse_does_not_touch_other_chain(session, user):
    # 독립된 로그인 두 번 = chain 두 개, 하나가 탈취돼도 다른 하나는 revoke되면 안 됨
    raw_a1 = await issue_refresh(session, user.id)
    raw_b1 = await issue_refresh(session, user.id)
    chain_b = (await _row_for(session, raw_b1)).chain_id
    await rotate_refresh(session, raw_a1)
    with pytest.raises(RefreshError):
        await rotate_refresh(session, raw_a1)   # chain A에서 재사용
    rows_b = (
        await session.execute(
            select(RefreshToken).where(RefreshToken.chain_id == chain_b)
        )
    ).scalars().all()
    assert all(not r.revoked for r in rows_b)   # chain B는 그대로


@pytest.mark.asyncio
async def test_rotate_expired_token_raises(session, user):
    raw = await issue_refresh(session, user.id, ttl_seconds=-1)  # 이미 만료
    with pytest.raises(RefreshError):
        await rotate_refresh(session, raw)


async def _set_login_at(session, raw, days_ago):
    """토큰이 속한 chain의 첫 로그인을 days_ago일 전으로 옮기고 그 시각을 돌려주는 함수"""
    login_at = datetime.now(timezone.utc) - timedelta(days=days_ago)
    row = await _row_for(session, raw)
    row.created_at = login_at
    await session.commit()
    return login_at


@pytest.mark.asyncio
async def test_rotate_refuses_session_30_days_after_login(session, user):
    # 토큰 자체의 만료(14일)는 남아 있어도 로그인 30일이 지나면 거부 — 변경 전에 발급된 토큰도 해당
    first = await issue_refresh(session, user.id)
    current = await rotate_refresh(session, first)
    await _set_login_at(session, first, days_ago=30)
    with pytest.raises(RefreshError):
        await rotate_refresh(session, current)


@pytest.mark.asyncio
async def test_rotated_token_expires_no_later_than_30_days_after_login(session, user):
    first = await issue_refresh(session, user.id)
    current = await rotate_refresh(session, first)
    login_at = await _set_login_at(session, first, days_ago=20)
    successor = await rotate_refresh(session, current)
    assert (await _row_for(session, successor)).expires_at == login_at + timedelta(days=30)


@pytest.mark.asyncio
async def test_rotated_token_keeps_14_day_expiry_within_limit(session, user):
    raw = await rotate_refresh(session, await issue_refresh(session, user.id))
    remaining = (await _row_for(session, raw)).expires_at - datetime.now(timezone.utc)
    assert timedelta(days=13, hours=23) < remaining <= timedelta(days=14)


@pytest.mark.asyncio
async def test_concurrent_rotation_no_valid_children_explosion(factory, user):
    """TOCTOU 회귀 — 토큰 하나를 동시에 rotation해도 유효한 자식 토큰이 여러 개 생기지 않는지 확인"""
    async with factory() as s0:
        raw = await issue_refresh(s0, user.id)
        chain_id = (await _row_for(s0, raw)).chain_id

    async def rotate_once():
        """같은 토큰으로 rotation을 한 번 시도하고 결과(새 토큰 또는 RefreshError)를 돌려주는 함수"""
        # 동시 task마다 자기 세션 (async 세션은 공유 불가)
        async with factory() as s:
            try:
                return await rotate_refresh(s, raw)
            except RefreshError as exc:
                return exc

    results = await asyncio.gather(*[rotate_once() for _ in range(8)])

    # (b) 동시 요청 폭주에서 reuse detection이 최소 한 번은 작동해야 함
    assert any(isinstance(r, RefreshError) for r in results)

    parent_hash = hashlib.sha256(raw.encode()).hexdigest()
    async with factory() as s:
        chain_rows = (
            await s.execute(select(RefreshToken).where(RefreshToken.chain_id == chain_id))
        ).scalars().all()
        active = [r for r in chain_rows if not r.revoked]
        active_children = [r for r in active if r.token_hash != parent_hash]
        # (a) 유효한 자식이 여럿 생기지 않음 — 원래 결함은 유효한 자식 8개
        # 수정 후 불변식: 동시 재사용이 chain을 revoke → 이긴 쪽 후속 토큰도 revoke — 유효한 자식 0개
        #   진 쪽 UPDATE는 이긴 쪽의 row lock에서 대기 → commit 뒤 조건 재평가 → 0 row → 재사용 경로
        assert len(active_children) == 0
        # (c) chain revoke 뒤 chain 전체에 유효 토큰 0개
        assert len(active) == 0


@pytest.mark.asyncio
async def test_issue_refresh_commit_false_defers_persistence(factory, user):
    """commit=False면 호출자가 commit하기 전까지 새 row가 다른 연결에서 안 보이는지 확인 (report #3)"""

    # 위 동시 rotation 테스트는 버그 코드에서도 통과할 수 있음 → 이 테스트가 원자성을 확실하게 검사
    async with factory() as writer:
        raw = await issue_refresh(writer, user.id, commit=False)
        # 아직 commit 전 → 별도 연결(자기 backend)에서는 안 보임
        async with factory() as reader:
            assert await _row_for(reader, raw) is None
        await writer.commit()
    # 호출자가 commit한 뒤에는 어디서나 보임
    async with factory() as reader:
        assert await _row_for(reader, raw) is not None
