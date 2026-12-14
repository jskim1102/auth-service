"""이메일 인증 — POST /auth/email/verify, POST /auth/email/verify/resend 검증"""
import asyncio
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from limits import parse
from sqlalchemy import select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db import get_session
from app.models import EmailVerification, User
from app.routes import auth_email, auth_local
from app.security.middleware import apply_security, limiter, reset_limit
from app.tokens import issue_access
from tests.test_migration import _async_test_url

VERIFY = "/auth/email/verify"
RESEND = VERIFY + "/resend"
BASE_URL = "https://app.example.com"
CONCURRENT_REQUESTS = 12


@pytest.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture, 동시 요청 수만큼 연결 pool 확보"""
    engine = create_async_engine(_async_test_url(), pool_size=CONCURRENT_REQUESTS)
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()


@pytest.fixture
async def client(factory, monkeypatch):
    """auth_local·auth_email 라우터 + 보안 설정을 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
    # 끝의 '/'는 메일 링크 생성 시 rstrip('/')로 제거되는지도 함께 확인하는 셈
    monkeypatch.setenv("APP_BASE_URL", BASE_URL + "/")
    app = FastAPI()
    apply_security(app)
    app.include_router(auth_local.router)
    app.include_router(auth_email.router)

    async def session_per_request():
        """운영 get_session 대신 테스트 DB 세션을 요청마다 새로 주는 의존성 함수"""
        async with factory() as session:
            yield session

    app.dependency_overrides[get_session] = session_per_request
    async with AsyncClient(transport=ASGITransport(app=app), base_url=BASE_URL) as client:
        yield client


@pytest.fixture
def credentials():
    """가입·로그인에 쓸 계정 정보(username·email·랜덤 비밀번호)를 만드는 fixture"""
    return {"username": "sample", "email": "sample@example.com", "password": secrets.token_urlsafe()}


def emailed_token(message):
    """인증 메일 본문에서 /verify-email?token= 링크를 찾아 토큰 원문을 꺼내는 함수"""
    prefix = BASE_URL + "/verify-email?token="
    link, = [line for line in message.get_content().splitlines() if line.startswith(prefix)]
    token = link.removeprefix(prefix)
    assert token
    return token


@pytest.fixture
async def signup_token(client, credentials, smtp_outbox):
    """가입을 실행하고 발송된 인증 메일에서 토큰을 꺼내 주는 fixture"""
    response = await client.post("/auth/signup", json=credentials)
    assert response.status_code == 201
    account = response.json()
    assert isinstance(account.pop("id"), int)
    assert account == {"username": credentials["username"], "email": credentials["email"]}
    message, = smtp_outbox
    assert str(message["To"]) == credentials["email"]
    return emailed_token(message)


@pytest.fixture
async def owner_headers(client, credentials, signup_token):
    """가입한 계정으로 로그인해 Bearer access token header를 만들어 주는 fixture"""
    login = await client.post("/auth/login", json={
        "identifier": credentials["username"], "password": credentials["password"],
    })
    assert login.status_code == 200
    return {"Authorization": "Bearer " + login.json()["access_token"]}


async def test_signup_login_and_verify(client, factory, owner_headers, signup_token):
    async with factory() as session:
        user = (await session.scalars(select(User))).one()
        token = (await session.scalars(select(EmailVerification))).one()
        assert user.email_verified_at is None
        assert token.user_id == user.id and not token.used
        assert token.token_hash == hashlib.sha256(signup_token.encode()).hexdigest()
        remaining = token.expires_at - datetime.now(timezone.utc)
        assert timedelta(hours=24) - timedelta(minutes=1) < remaining <= timedelta(hours=24)

    verified = await client.post(VERIFY, json={"token": signup_token}, headers=owner_headers)
    assert verified.status_code == 204 and verified.content == b""
    assert (await client.post(VERIFY, json={"token": signup_token}, headers=owner_headers)).status_code == 400
    async with factory() as session:
        assert await session.scalar(select(User.email_verified_at)) is not None
        assert await session.scalar(select(EmailVerification.used)) is True


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer invalid"}])
async def test_verify_requires_access(client, factory, signup_token, headers):
    response = await client.post(VERIFY, json={"token": signup_token}, headers=headers)
    assert response.status_code == 401
    async with factory() as session:
        assert (await session.scalars(select(EmailVerification.used))).one() is False
        assert (await session.scalars(select(User.email_verified_at))).one() is None


async def test_verify_requires_token_owner(client, factory, signup_token):
    async with factory.begin() as session:
        other = User(email="other@example.com")
        session.add(other)
        await session.flush()
        headers = {"Authorization": "Bearer " + issue_access(other)}
    response = await client.post(VERIFY, json={"token": signup_token}, headers=headers)
    assert response.status_code == 400
    async with factory() as session:
        assert (await session.scalars(select(EmailVerification.used))).one() is False
        assert (await session.scalars(select(User.email_verified_at))).all() == [None, None]


async def test_expired_and_unknown_tokens(client, factory, signup_token, owner_headers):
    async with factory.begin() as session:
        await session.execute(update(EmailVerification).values(
            expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        ))
    for token in (signup_token, secrets.token_urlsafe()):
        assert (await client.post(VERIFY, json={"token": token}, headers=owner_headers)).status_code == 400
    async with factory() as session:
        assert await session.scalar(select(User.email_verified_at)) is None
        assert await session.scalar(select(EmailVerification.used)) is False


async def test_concurrent_verify_consumes_token_exactly_once(client, signup_token, owner_headers):
    responses = await asyncio.gather(*(
        client.post(VERIFY, json={"token": signup_token}, headers=owner_headers) for _ in range(CONCURRENT_REQUESTS)
    ))
    assert sorted(r.status_code for r in responses) == [204] + [400] * (CONCURRENT_REQUESTS - 1)


async def test_resend(client, factory, credentials, signup_token, smtp_outbox, owner_headers):
    """인증 메일 재발송 전체 흐름을 확인하는 테스트"""
    smtp_outbox.clear()
    email = {"email": credentials["email"]}

    # 있는 email·없는 email 모두 같은 202
    known = await client.post(RESEND, json=email)
    unknown = await client.post(RESEND, json={"email": "missing@example.com"})
    assert known.status_code == unknown.status_code == 202
    assert known.content == unknown.content
    message, = smtp_outbox
    assert str(message["To"]) == credentials["email"]
    new_token = emailed_token(message)
    assert new_token != signup_token
    assert (await client.post(VERIFY, json={"token": new_token}, headers=owner_headers)).status_code == 204
    async with factory() as session:
        verified_at = await session.scalar(select(User.email_verified_at))
        assert verified_at is not None

    # 인증 뒤 resend는 메일 없음, 옛 가입 토큰도 여전히 유효하지만 첫 인증 시각은 유지
    verified = await client.post(RESEND, json=email)
    assert verified.status_code == 202 and verified.content == known.content
    assert smtp_outbox == [message]
    assert (await client.post(VERIFY, json={"token": signup_token}, headers=owner_headers)).status_code == 204
    async with factory() as session:
        assert await session.scalar(select(User.email_verified_at)) == verified_at
        assert len((await session.scalars(select(EmailVerification.id))).all()) == 2


async def test_resend_rate_limit(client):
    limiter.reset()
    try:
        # 매번 다른 주소 → 수신 주소 한도가 아니라 이 라우트의 IP 한도를 확인
        for n in range(parse(reset_limit).amount):
            response = await client.post(RESEND, json={"email": f"missing-{n}@example.com"})
            assert response.status_code == 202
        response = await client.post(RESEND, json={"email": "missing@example.com"})
        assert response.status_code == 429
    finally:
        limiter.reset()


async def test_mail_failure_keeps_signup_and_resend_responses(client, credentials, monkeypatch, caplog):
    """SMTP가 실패해도 가입 201·resend 202가 그대로이고 실패는 경고 로그로만 남는지 확인"""
    async def fail(message):
        """항상 SMTP 장애를 흉내 내는 가짜 _deliver"""
        raise OSError("SMTP unavailable")

    monkeypatch.setattr("app.email._deliver", fail)
    assert (await client.post("/auth/signup", json=credentials)).status_code == 201
    known = await client.post(RESEND, json={"email": credentials["email"]})
    unknown = await client.post(RESEND, json={"email": "missing@example.com"})
    assert known.status_code == unknown.status_code == 202
    assert known.content == unknown.content
    assert caplog.text.count("Verification email delivery failed") == 2


@pytest.mark.parametrize(("sqlstate", "failures", "status"), [("40P01", 1, 204), ("40001", 2, 400)])
async def test_verify_retries_transaction_once(client, signup_token, owner_headers, monkeypatch, sqlstate, failures, status):
    """commit이 재시도 가능한 에러로 실패할 때 1회만 재시도하는지 확인"""
    commit = AsyncSession.commit
    attempts = 0

    async def transient_commit_failure(session):
        """처음 failures번은 지정 sqlstate의 DBAPIError를 내고 그 뒤엔 진짜 commit을 하는 가짜 commit"""
        nonlocal attempts
        attempts += 1
        if attempts <= failures:
            cause = Exception("transaction conflict")
            cause.sqlstate = sqlstate
            raise DBAPIError(None, None, cause)
        await commit(session)

    monkeypatch.setattr(AsyncSession, "commit", transient_commit_failure)
    assert (await client.post(VERIFY, json={"token": signup_token}, headers=owner_headers)).status_code == status
    assert attempts == 2

    # 2번 실패 → rollback됐으므로 토큰은 그대로 → 다시 요청하면 204
    if failures == 2:
        assert (await client.post(VERIFY, json={"token": signup_token}, headers=owner_headers)).status_code == 204
