"""만료된 토큰 row 삭제 검증"""
import asyncio
import contextlib
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import pytest_asyncio
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.cleanup as cleanup
import app.main as main
from app.db import make_engine
from app.models import EmailVerification, OAuthCode, OAuthState, PasswordReset, RefreshToken, User
from tests.test_migration import _async_test_url

ONE_TIME_MODELS = [PasswordReset, EmailVerification, OAuthState, OAuthCode]


@pytest_asyncio.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    engine = make_engine(_async_test_url())
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest_asyncio.fixture
async def user_id(factory):
    """토큰 주인이 될 사용자 번호를 주는 fixture"""
    async with factory() as s:
        user = User(email=f"{uuid.uuid4().hex[:12]}@e.com")
        s.add(user)
        await s.commit()
        return user.id


def _token(model, user_id, expired_for: timedelta, **extra):
    """expired_for 전에 만료된(음수면 아직 유효한) 토큰 row를 만드는 함수"""
    values = {"expires_at": datetime.now(timezone.utc) - expired_for, **extra}
    if model is OAuthState:
        values |= {"state_hash": uuid.uuid4().hex, "code_verifier": "v", "provider": "google"}
    elif model is OAuthCode:
        values |= {"code_hash": uuid.uuid4().hex, "user_id": user_id}
    else:
        values |= {"token_hash": uuid.uuid4().hex, "user_id": user_id}
    return model(**values)


async def _save(factory, *rows):
    """row들을 저장하는 함수"""
    async with factory() as s:
        s.add_all(rows)
        await s.commit()


async def _remaining(factory, model):
    """남아 있는 row의 id를 모으는 함수"""
    async with factory() as s:
        return set(await s.scalars(select(model.id)))


@pytest.mark.parametrize("model", ONE_TIME_MODELS)
async def test_deletes_one_time_tokens_expired_over_an_hour_ago(factory, user_id, model):
    old = _token(model, user_id, timedelta(minutes=61))
    recent = _token(model, user_id, timedelta(minutes=59))
    valid = _token(model, user_id, timedelta(minutes=-10))
    await _save(factory, old, recent, valid)
    assert await cleanup.delete_expired(factory) is True
    assert await _remaining(factory, model) == {recent.id, valid.id}


async def test_deletes_fully_expired_login_at_once(factory, user_id):
    chain = uuid.uuid4()
    await _save(factory, *(
        _token(RefreshToken, user_id, timedelta(days=days), chain_id=chain, revoked=days > 1) for days in (1, 2, 3)
    ))
    await cleanup.delete_expired(factory)
    assert await _remaining(factory, RefreshToken) == set()


async def test_keeps_every_row_of_login_with_unexpired_token(factory, user_id):
    # 만료된 row까지 남아야 로그인 시각(30일 제한)과 이미 교체된 토큰을 알 수 있음
    ongoing, logged_out = uuid.uuid4(), uuid.uuid4()
    rows = [
        _token(RefreshToken, user_id, timedelta(days=10), chain_id=ongoing, revoked=True),
        _token(RefreshToken, user_id, timedelta(days=-4), chain_id=ongoing),
        _token(RefreshToken, user_id, timedelta(days=-4), chain_id=logged_out, revoked=True),
    ]
    await _save(factory, *rows)
    await cleanup.delete_expired(factory)
    assert await _remaining(factory, RefreshToken) == {r.id for r in rows}


async def test_failure_in_one_table_does_not_stop_others(factory, user_id, caplog):
    await _save(factory, *(_token(m, user_id, timedelta(days=1)) for m in ONE_TIME_MODELS))
    impatient = create_async_engine(_async_test_url(), connect_args={"server_settings": {"lock_timeout": "100"}})
    async with factory() as blocking:
        await blocking.execute(text("LOCK TABLE password_resets"))
        assert await cleanup.delete_expired(async_sessionmaker(impatient)) is False
    await impatient.dispose()
    assert "password_resets" in caplog.text
    remaining = {m: len(await _remaining(factory, m)) for m in ONE_TIME_MODELS}
    assert remaining == {PasswordReset: 1, EmailVerification: 0, OAuthState: 0, OAuthCode: 0}


async def test_loop_runs_at_start_then_daily_and_retries_failure_sooner(monkeypatch):
    results, delays = iter([True, False, True]), []

    async def fake_delete(_factory):
        """정해 둔 성공 여부를 차례로 돌려주는 가짜 함수"""
        return next(results)

    async def fake_sleep(seconds):
        """기다리지 않고 시간만 기록하는 가짜 함수, 세 번째에 멈춤"""
        delays.append(seconds)
        if len(delays) == 3:
            raise asyncio.CancelledError

    monkeypatch.setattr(cleanup, "delete_expired", fake_delete)
    monkeypatch.setattr(cleanup, "asyncio", SimpleNamespace(sleep=fake_sleep))
    with contextlib.suppress(asyncio.CancelledError):
        await cleanup.cleanup_loop()
    assert delays == [24 * 60 * 60, 60 * 60, 24 * 60 * 60]


async def test_app_runs_cleanup_until_shutdown(monkeypatch):
    # 실제 작업은 DATABASE_URL(개발 DB일 수 있음)에 붙으므로 가짜로 바꿔 시작과 종료만 확인
    started, stopped = asyncio.Event(), asyncio.Event()

    async def fake_loop():
        """시작과 취소를 기록하는 가짜 작업"""
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    monkeypatch.setattr(main, "cleanup_loop", fake_loop)
    async with main.app.router.lifespan_context(main.app):
        async with asyncio.timeout(1):
            await started.wait()
        assert not stopped.is_set()
    assert stopped.is_set()
