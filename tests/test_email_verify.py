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
    engine = create_async_engine(_async_test_url(), pool_size=CONCURRENT_REQUESTS)
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()


@pytest.fixture
async def client(factory, monkeypatch):
    monkeypatch.setenv("APP_BASE_URL", BASE_URL + "/")
    app = FastAPI()
    apply_security(app)
    app.include_router(auth_local.router)
    app.include_router(auth_email.router)

    async def session_per_request():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_session] = session_per_request
    async with AsyncClient(transport=ASGITransport(app=app), base_url=BASE_URL) as client:
        yield client


@pytest.fixture
def credentials():
    return {"username": "sample", "email": "sample@example.com", "password": secrets.token_urlsafe()}


def emailed_token(message):
    prefix = BASE_URL + "/verify-email?token="
    link, = [line for line in message.get_content().splitlines() if line.startswith(prefix)]
    token = link.removeprefix(prefix)
    assert token
    return token


@pytest.fixture
async def signup_token(client, credentials, smtp_outbox):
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
    smtp_outbox.clear()
    email = {"email": credentials["email"]}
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
        for _ in range(parse(reset_limit).amount):
            response = await client.post(RESEND, json={"email": "missing@example.com"})
            assert response.status_code == 202
        response = await client.post(RESEND, json={"email": "missing@example.com"})
        assert response.status_code == 429
    finally:
        limiter.reset()


async def test_mail_failure_keeps_signup_and_resend_responses(client, credentials, monkeypatch, caplog):
    async def fail(message):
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
    commit = AsyncSession.commit
    attempts = 0

    async def transient_commit_failure(session):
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
    if failures == 2:
        assert (await client.post(VERIFY, json={"token": signup_token}, headers=owner_headers)).status_code == 204
