"""메일 장애가 응답과 DB 연결에 영향을 주지 않는지, SMTP 암호화 설정이 그대로 전달되는지 검증"""
import asyncio

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

import app.email as email_mod
from app.config import get_settings
from app.db import get_session, make_engine
from app.models import User
from app.routes import auth_email, auth_find, auth_local, auth_reset
from tests.test_migration import _async_test_url

EMAIL = "mail-user@example.com"
USERNAME = "delivery-test"

# 메일을 보내는 네 API: (경로, body, 정상 상태 코드)
MAIL_APIS = [
    pytest.param("/auth/signup", {"username": "new-user", "email": "new@example.com", "password": "S3cret-pass!"},
                 201, id="signup"),
    pytest.param("/auth/email/verify/resend", {"email": EMAIL}, 202, id="resend"),
    pytest.param("/auth/password/reset-request", {"identifier": USERNAME}, 202, id="reset"),
    pytest.param("/auth/username/find", {"email": EMAIL}, 202, id="find"),
]


@pytest_asyncio.fixture
async def engine():
    """연결 사용량을 확인할 수 있게 engine을 주는 fixture"""
    engine = make_engine(_async_test_url())
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def app(engine):
    """메일을 보내는 라우터와 미인증 사용자 하나를 준비한 앱을 만드는 fixture"""
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory.begin() as s:
        s.add(User(email=EMAIL, username=USERNAME))
    app = FastAPI()
    for module in (auth_email, auth_find, auth_local, auth_reset):
        app.include_router(module.router)

    async def _override_session():
        """운영 get_session 대신 테스트 DB 세션을 주는 의존성 함수"""
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    return app


@pytest.mark.parametrize(("path", "body", "expected"), MAIL_APIS)
async def test_response_does_not_wait_for_mail(app, engine, monkeypatch, path, body, expected):
    """메일 서버가 답하지 않아도 응답이 먼저 끝나고, 발송하는 동안 DB 연결을 잡지 않는지 확인"""
    responded, delivering, unblock = asyncio.Event(), asyncio.Event(), asyncio.Event()
    held = []

    async def hang(*_args, **_kwargs):
        """풀어 줄 때까지 끝나지 않는 가짜 aiosmtplib.send"""
        held.append(engine.pool.checkedout())
        delivering.set()
        await unblock.wait()

    async def watch(scope, receive, send):
        """응답 전송이 끝난 시점을 알려 주는 ASGI 앱 (httpx는 background 작업까지 기다린 뒤 응답을 돌려줌)"""
        async def forward(message):
            """응답 메시지를 넘기고 마지막 조각이면 표시하는 함수"""
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body"):
                responded.set()

        await app(scope, receive, forward)

    monkeypatch.setattr("aiosmtplib.send", hang)
    async with AsyncClient(transport=ASGITransport(app=watch), base_url="http://test") as client:
        request = asyncio.create_task(client.post(path, json=body))
        try:
            async with asyncio.timeout(5):
                await delivering.wait()
            answered_first = responded.is_set()
        finally:
            unblock.set()
            response = await request
    assert response.status_code == expected
    assert answered_first
    assert held == [0]


@pytest.mark.parametrize(("path", "body", "expected"), MAIL_APIS)
async def test_mail_failure_keeps_response_and_logs_only_kind(app, monkeypatch, caplog, path, body, expected):
    """메일 서버 오류가 응답을 바꾸지 않고, 로그에 주소·토큰·아이디가 남지 않는지 확인"""
    bodies = []

    async def fail(message, **_kwargs):
        """메일 내용이 담긴 오류를 내는 가짜 aiosmtplib.send"""
        bodies.append(message.get_content())
        raise OSError(f"{message['To']} {message.get_content()}")

    monkeypatch.setattr("aiosmtplib.send", fail)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(path, json=body)
    assert response.status_code == expected
    assert len(bodies) == 1
    record, = [r for r in caplog.records if r.name == "app.email"]
    assert record.getMessage().endswith("email delivery failed (OSError)")
    for secret in (EMAIL, "new@example.com", USERNAME, "token="):
        assert secret not in caplog.text


@pytest.fixture
def tls_mode(monkeypatch):
    """SMTP_TLS_MODE를 바꿔 설정을 다시 읽게 하는 fixture"""

    def use(mode):
        """env를 바꾸고 캐시된 설정을 비우는 함수"""
        monkeypatch.setenv("SMTP_TLS_MODE", mode)
        get_settings.cache_clear()

    yield use
    get_settings.cache_clear()


@pytest.mark.parametrize(
    ("mode", "start_tls", "use_tls"),
    [("starttls", True, False), ("tls", False, True), ("none", False, False)],
)
async def test_tls_mode_is_passed_to_smtp(monkeypatch, tls_mode, mode, start_tls, use_tls):
    options = {}

    async def capture(_message, **kwargs):
        """전송 옵션을 기록하는 가짜 aiosmtplib.send"""
        options.update(kwargs)

    monkeypatch.setattr("aiosmtplib.send", capture)
    tls_mode(mode)
    await email_mod.send_username_email("u@e.com", "handle")
    assert (options["start_tls"], options["use_tls"]) == (start_tls, use_tls)


@pytest.mark.parametrize(("mode", "warned"), [("starttls", False), ("tls", False), ("none", True)])
def test_plaintext_mode_warns_at_startup(tls_mode, caplog, mode, warned):
    tls_mode(mode)
    get_settings()
    assert ("SMTP_TLS_MODE=none" in caplog.text) is warned
