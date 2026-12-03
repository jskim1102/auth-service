"""phase3.ckpt0 #17 — async DB 세션이 실제 postgres에 닿는지 검증 (SELECT 1)"""
import os

import pytest
from sqlalchemy import text

from app.db import make_engine, make_session_factory


def _test_db_url() -> str:
    """테스트 DB 주소를 가져오기 위한 함수, 없으면 skip"""
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL not set")
    return url


@pytest.mark.asyncio
async def test_async_session_selects_one():
    engine = make_engine(_test_db_url())
    session_factory = make_session_factory(engine)
    async with session_factory() as session:
        result = await session.execute(text("SELECT 1"))
        assert result.scalar_one() == 1
    await engine.dispose()
