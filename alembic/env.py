# Alembic 실행 환경 — `alembic upgrade/downgrade` 때마다 DB 연결과 migration 실행을 맡는 파일
import asyncio
import os
from logging.config import fileConfig

from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy import pool

from alembic import context

# models를 import해 모든 테이블을 Base.metadata에 등록 (autogenerate 비교 대상 + target_metadata)
# app.db를 import하면 Settings도 로딩됨 → 필수 설정 3개가 모두 있어야 실행됨
from app.db import Base
from app import models  # noqa: F401  (import 부수효과: 테이블 등록 — 처음 4개, 지금은 7개)

# alembic.ini 내용을 담은 설정 객체
config = context.config

# alembic.ini의 [loggers] 등 로깅 설정 적용
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# autogenerate(`alembic revision --autogenerate`)가 실제 DB와 비교할 모델 정의
target_metadata = Base.metadata


def _database_url() -> str:
    """migration을 적용할 DB 주소를 고르는 함수"""

    # TEST_DATABASE_URL이 있으면 테스트 DB, 없으면 앱의 DATABASE_URL (option A)
    # 컨테이너 안에서는 Dockerfile CMD와 docker-compose가 TEST_DATABASE_URL을 빈 값으로 지움
    return os.environ.get("TEST_DATABASE_URL") or os.environ["DATABASE_URL"]


def run_migrations_offline() -> None:
    """DB에 접속하지 않고 SQL 문만 만들어 출력하기 위한 offline 모드 실행 함수 (`alembic upgrade --sql`)"""
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        # 파라미터를 바인딩하지 않고 값을 SQL 문에 직접 넣어 출력
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def _do_run_migrations(connection) -> None:
    """이미 열린 동기식 연결 위에서 migration을 실행하는 함수 (run_sync로 호출됨)"""
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    """실제 DB에 async engine으로 접속해 migration을 적용하기 위한 online 모드 실행 함수"""

    # NullPool: 연결을 재사용하지 않음 (한 번 실행하고 끝나는 프로세스라 pool 불필요)
    # run_sync: Alembic의 migration API가 동기식이라 async 연결에서 동기 함수를 실행
    connectable = create_async_engine(_database_url(), poolclass=pool.NullPool)
    async with connectable.connect() as connection:
        await connection.run_sync(_do_run_migrations)
    await connectable.dispose()


# `alembic ... --sql`이면 offline, 아니면 online
if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
