"""async DB 연결과 요청별 세션을 만드는 파일 (SQLAlchemy + asyncpg)"""
from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.config import get_settings


class Base(DeclarativeBase):
    """모든 ORM 모델이 상속하는 선언 기반 클래스 — Alembic migration 대상 metadata도 이것을 공유"""


# 함수로 분리한 이유: 테스트가 TEST_DATABASE_URL로 별도 engine을 만들 수 있게 함
def make_engine(database_url: str) -> AsyncEngine:
    """주어진 주소로 async engine(DB 연결 pool)을 만드는 함수"""

    # pool_pre_ping=True: pool에서 연결을 꺼낼 때 살아 있는지 먼저 확인
    #   → DB 재시작 등으로 끊긴 연결 때문에 요청이 실패하는 일 방지
    # isolation level 미지정 → Postgres 기본 READ COMMITTED
    # hide_parameters=True: DB 에러 메시지에서 SQL 인자를 뺌 → 이메일·로그인 입력값이 로그에 남지 않음
    return create_async_engine(database_url, pool_pre_ping=True, hide_parameters=True)


def make_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """engine에 묶인 AsyncSession을 만드는 factory를 돌려주는 함수"""

    # expire_on_commit=False: commit 뒤에도 ORM 객체 속성을 그대로 읽을 수 있게 함
    # - True(기본)면 commit 뒤 속성 접근 시 DB를 다시 읽으려 함 → async에서는 암묵적 I/O가 불가해 에러
    # - 예: signup이 commit 뒤 user.id·user.email로 응답을 만드는 부분
    return async_sessionmaker(engine, expire_on_commit=False)


# DATABASE_URL에 연결된 앱 전역 engine + session factory, 모듈 import 시 한 번 생성
# 필수 설정이 빠졌으면 여기서 get_settings()가 ValidationError → 앱이 시작되지 않음
_engine = make_engine(get_settings().DATABASE_URL)
_session_factory = make_session_factory(_engine)


async def get_session() -> AsyncIterator[AsyncSession]:
    """요청마다 AsyncSession 하나를 열어 주고, 요청이 끝나면 닫기 위한 FastAPI 의존성 함수"""

    # 핸들러 인자에 Depends(get_session)을 쓰면 FastAPI가 이 함수를 불러 session을 넣어 줌
    # - yield 앞 = 준비, yield 뒤(async with 종료) = 정리
    # - txn은 첫 쿼리에서 자동 시작, commit은 각 핸들러가 직접 함, commit 안 된 변경은 close 때 버려짐
    async with _session_factory() as session:
        yield session
