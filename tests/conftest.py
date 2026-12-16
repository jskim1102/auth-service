"""모든 테스트가 공유하는 준비 코드(.env 로딩, 메일 차단, DB 비우기), pytest가 가장 먼저 읽음"""
import json
import logging
import os
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

_ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


def _load_env() -> None:
    """프로젝트 루트의 .env를 읽어 아직 없는 키만 os.environ에 넣기 위한 함수"""
    if not _ENV_FILE.exists():
        return
    for line in _ENV_FILE.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip())  # 이미 설정된 실제 환경 변수가 우선


# app 모듈이 import되기 전에 실행 → `source .env` 없이 `pytest`만으로 실행 가능
_load_env()


@pytest.fixture(autouse=True)
def smtp_outbox(monkeypatch):
    """모든 테스트에서 실제 SMTP 발송을 막고 보낸 메일을 모으기 위한 fixture, 반환값: EmailMessage 목록"""
    messages = []

    async def capture(message, **kwargs):
        """aiosmtplib.send 대신 메시지를 목록에 추가만 하는 가짜 함수"""
        messages.append(message)

    monkeypatch.setattr("aiosmtplib.send", capture)
    return messages


@pytest.fixture(autouse=True)
def _no_breach_lookup(monkeypatch):
    """모든 테스트에서 외부 유출 조회를 막는 fixture, 모든 비밀번호를 유출되지 않은 것으로 봄"""

    async def not_breached(_password):
        """외부로 요청하지 않는 가짜 조회 함수"""
        return False

    monkeypatch.setattr("app.security.password_policy.is_breached", not_breached)


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    """앞 테스트의 요청 횟수가 이어져 429가 나지 않게 하는 fixture"""
    from app.security import mail_limits
    from app.security.middleware import limiter

    limiter.reset()
    mail_limits._ip_window._hits.clear()
    mail_limits._address_window._hits.clear()


@pytest.fixture
def security_events():
    """기록된 보안 이벤트를 dict로 모으기 위한 fixture"""
    from app.security.events import logger

    events = []
    handler = logging.Handler()
    handler.emit = lambda record: events.append(json.loads(record.getMessage()))
    logger.addHandler(handler)
    yield events
    logger.removeHandler(handler)


@pytest_asyncio.fixture(autouse=True)
async def _clean_db():
    """테스트끼리 데이터가 섞이지 않게 매 테스트 전에 모든 테이블을 비우는 fixture"""

    # TEST_DATABASE_URL이 없으면 건너뜀 (토큰 테스트 같은 DB 없는 단위 테스트용)
    url = os.getenv("TEST_DATABASE_URL")
    if not url:
        yield
        return

    # metadata를 읽기 전에 models를 import해 모든 테이블을 Base.metadata에 등록
    import app.models  # noqa: F401
    from app.db import Base

    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    # FK 역순으로 삭제: 자식 테이블(refresh_tokens 등)을 먼저 지워야 users 삭제가 FK 위반이 안 남
    # 등록된 모델 전부가 대상 → 모델을 추가해도 이 코드를 고칠 필요 없음
    async with factory() as session:
        for table in reversed(Base.metadata.sorted_tables):
            await session.execute(delete(table))
        await session.commit()
    await engine.dispose()
    yield
