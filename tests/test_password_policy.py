"""유출된 비밀번호와 아이디·이메일이 들어간 비밀번호를 가입·재설정에서 거부하는지 검증"""
import asyncio
import functools
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import PasswordReset, User
from app.routes import auth_local, auth_reset
from app.security import password_policy
from app.security.hashing import hash_password, verify_password
from app.security.password_policy import is_breached  # conftest가 바꾸기 전의 실제 함수
from tests.test_migration import _async_test_url

USERNAME = "Sample-User"
EMAIL = "mailbox.name@example.com"
OLD_PASSWORD = "OldPass1!"
BREACHED = {"detail": {"code": "password_breached", "message": "password found in a known data breach"}}
CONTAINS_IDENTITY = {
    "detail": {"code": "password_contains_identity", "message": "password must not contain username or email"}
}


def _sha1(password: str) -> str:
    """유출 목록과 같은 형식(대문자 SHA-1 hex)을 만드는 함수"""
    return hashlib.sha1(password.encode()).hexdigest().upper()


@pytest.fixture
def breach_api(monkeypatch):
    """유출 조회 API의 응답을 정하고 보낸 요청을 모으는 fixture"""
    requests = []

    def use(respond):
        """respond(request)가 돌려주는 응답을 쓰게 하는 함수"""
        async def handle(request):
            """요청을 기록하고 정해 둔 응답을 돌려주는 함수"""
            requests.append(request)
            result = respond(request)
            return await result if asyncio.iscoroutine(result) else result

        monkeypatch.setattr(
            password_policy.httpx, "AsyncClient",
            functools.partial(httpx.AsyncClient, transport=httpx.MockTransport(handle)),
        )
        return requests

    return use


async def test_breached_password_is_found_without_sending_it(breach_api):
    digest = _sha1("password123")
    requests = breach_api(lambda _: httpx.Response(200, text=f"{'0' * 35}:3\r\n{digest[5:]}:42\r\n"))
    assert await is_breached("password123") is True
    # 비밀번호 대신 해시 앞 5자리만 전송
    assert [str(r.url) for r in requests] == [f"https://api.pwnedpasswords.com/range/{digest[:5]}"]
    assert requests[0].headers["Add-Padding"] == "true"
    assert requests[0].content == b""


async def test_unlisted_password_is_not_breached(breach_api):
    breach_api(lambda _: httpx.Response(200, text=f"{'0' * 35}:3"))
    assert await is_breached("password123") is False


async def test_padding_entry_is_not_breached(breach_api):
    # 채움 항목은 횟수가 0
    breach_api(lambda _: httpx.Response(200, text=f"{_sha1('password123')[5:]}:0"))
    assert await is_breached("password123") is False


def _refuse(request):
    """연결 오류를 내는 응답 함수"""
    raise httpx.ConnectError("secret-detail", request=request)


@pytest.mark.parametrize(
    "respond",
    [_refuse, lambda _: httpx.Response(503), lambda _: httpx.Response(200, text="not a list")],
    ids=["connection", "status", "format"],
)
async def test_lookup_failure_allows_password_and_logs_only_kind(breach_api, caplog, respond):
    breach_api(respond)
    assert await is_breached("password123") is False
    assert "Breached password lookup failed" in caplog.text
    for secret in ("password123", _sha1("password123")[:5], "secret-detail"):
        assert secret not in caplog.text


async def test_slow_lookup_is_abandoned(breach_api, monkeypatch, caplog):
    monkeypatch.setattr(password_policy, "LOOKUP_TIMEOUT", 0.05)
    breach_api(lambda _: asyncio.sleep(30))
    async with asyncio.timeout(2):
        assert await is_breached("password123") is False
    assert "Breached password lookup failed (TimeoutError)" in caplog.text


@pytest_asyncio.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    engine = make_engine(_async_test_url())
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest_asyncio.fixture
async def client(factory):
    """가입·재설정 라우터를 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
    app = FastAPI()
    for module in (auth_local, auth_reset):
        app.include_router(module.router)

    async def _override_session():
        """운영 get_session 대신 테스트 DB 세션을 주는 의존성 함수"""
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac


@pytest.fixture
def breached(monkeypatch):
    """유출된 비밀번호 목록을 정하는 fixture, 조회한 비밀번호도 함께 기록"""
    listed, asked = set(), []

    async def lookup(password):
        """목록에 있으면 유출로 답하는 가짜 조회 함수"""
        asked.append(password)
        return password in listed

    monkeypatch.setattr(password_policy, "is_breached", lookup)
    return listed, asked


@pytest.fixture(params=["signup", "reset"])
def submit(request, client, factory):
    """새 비밀번호를 가입 또는 재설정으로 보내는 함수를 주는 fixture, 재설정은 같은 토큰을 계속 사용"""
    raw = secrets.token_urlsafe()

    async def send(password, username=USERNAME, email=EMAIL):
        """비밀번호를 보내고 (응답, 성공했을 때의 상태 코드)를 돌려주는 함수"""
        if request.param == "signup":
            body = {"username": username, "email": email, "password": password}
            return await client.post("/auth/signup", json=body), 201
        async with factory() as s:
            if await s.scalar(select(User.id)) is None:
                user = User(username=username, email=email, password_hash=hash_password(OLD_PASSWORD))
                s.add(user)
                await s.flush()
                s.add(PasswordReset(
                    token_hash=hashlib.sha256(raw.encode()).hexdigest(), user_id=user.id,
                    expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
                ))
                await s.commit()
        return await client.post("/auth/password/reset", json={"token": raw, "new_password": password}), 204

    return send


async def test_rejected_password_can_be_replaced(submit, breached, factory):
    """유출된 비밀번호는 거부되고, 바로 다른 비밀번호로 다시 시도할 수 있는지 확인"""
    breached[0].add("leaked-pass-1")
    response, _ = await submit("leaked-pass-1")
    assert (response.status_code, response.json()) == (422, BREACHED)

    response, success = await submit("unlisted-pass-1")
    assert response.status_code == success
    async with factory() as s:
        assert verify_password("unlisted-pass-1", await s.scalar(select(User.password_hash)))


@pytest.mark.parametrize("password", ["xx-sample-user-1", "SAMPLE-USER!!", "my.Mailbox.Name.9"])
async def test_password_containing_identity_is_rejected(submit, breached, password):
    response, _ = await submit(password)
    assert (response.status_code, response.json()) == (422, CONTAINS_IDENTITY)
    # 이미 거부된 비밀번호는 외부로 조회하지 않음
    assert breached[1] == []


async def test_lookup_failure_does_not_block_user(submit, breach_api, monkeypatch):
    """유출 조회 서비스가 응답하지 않아도 가입과 재설정이 되는지 확인"""
    monkeypatch.setattr(password_policy, "is_breached", is_breached)
    requests = breach_api(_refuse)
    response, success = await submit("unlisted-pass-1")
    assert response.status_code == success
    assert len(requests) == 1


async def test_identity_shorter_than_four_is_ignored(submit, breached):
    response, success = await submit("abc-xyz-12345", username="abc", email="xyz@example.com")
    assert response.status_code == success


async def test_reset_without_username_is_allowed(client, factory, breached):
    """SNS로 가입해 아이디가 없는 계정도 비밀번호를 설정할 수 있는지 확인"""
    raw = secrets.token_urlsafe()
    async with factory() as s:
        user = User(email=EMAIL)
        s.add(user)
        await s.flush()
        s.add(PasswordReset(
            token_hash=hashlib.sha256(raw.encode()).hexdigest(), user_id=user.id,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
        ))
        await s.commit()
    response = await client.post("/auth/password/reset", json={"token": raw, "new_password": "None-pass-123"})
    assert response.status_code == 204


async def test_unusable_token_is_rejected_before_lookup(client, breached):
    response = await client.post("/auth/password/reset", json={"token": "unknown", "new_password": "any-pass-1"})
    assert response.status_code == 400
    assert breached[1] == []


async def test_duplicate_signup_is_rejected_before_lookup(client, breached):
    body = {"username": USERNAME, "email": EMAIL, "password": "unlisted-pass-1"}
    assert (await client.post("/auth/signup", json=body)).status_code == 201
    breached[1].clear()
    assert (await client.post("/auth/signup", json=body)).status_code == 409
    assert breached[1] == []


async def test_lookup_does_not_hold_db_connection(submit, factory, monkeypatch):
    """외부 조회를 기다리는 동안 DB 연결을 잡지 않는지 확인"""
    held = []

    async def lookup(_password):
        """조회 시점의 사용 중인 DB 연결 수를 기록하는 가짜 조회 함수"""
        held.append(factory.kw["bind"].pool.checkedout())
        return False

    monkeypatch.setattr(password_policy, "is_breached", lookup)
    response, success = await submit("unlisted-pass-1")
    assert response.status_code == success
    assert held == [0]
