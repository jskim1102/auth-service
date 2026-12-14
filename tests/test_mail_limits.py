"""메일을 보내는 네 API의 IP 한도·수신 주소 한도와 SNS 로그인 시작 한도 검증"""
import subprocess
import sys

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.db import get_session, make_engine
from app.models import PasswordReset, User
from app.routes import auth_email, auth_find, auth_local, auth_reset, oauth
from app.security import mail_limits
from app.security.hashing import hash_password
from app.security.middleware import limiter, read_limit
from tests.test_migration import _async_test_url

PROXY = "10.0.0.2"
EMAIL = "owner@example.com"
USERNAME = "limit-owner"
LIMIT = 10  # 같은 주소로 보내는 메일의 기본 한도
WINDOW = 30 * 60


@pytest_asyncio.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    engine = make_engine(_async_test_url())
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest_asyncio.fixture
async def client(factory):
    """미인증 사용자 하나가 있는 앱을, 신뢰하는 프록시를 거쳐 호출하는 httpx 클라이언트를 만드는 fixture"""
    async with factory.begin() as s:
        s.add(User(email=EMAIL, username=USERNAME, password_hash=hash_password("OldPass1!")))
    app = FastAPI()
    for module in (auth_email, auth_find, auth_local, auth_reset, oauth):
        app.include_router(module.router)

    async def _override_session():
        """운영 get_session 대신 테스트 DB 세션을 주는 의존성 함수"""
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=ProxyHeadersMiddleware(app, trusted_hosts=PROXY), client=(PROXY, 1234))
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest.fixture
def proxied(monkeypatch):
    """프록시 설정이 있는 상태로 만드는 fixture, 이때만 IP 한도를 적용함"""
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", PROXY)


@pytest.fixture
def clock(monkeypatch):
    """한도 집계가 보는 시각을 정하는 fixture, clock.now를 바꿔 시간을 보냄"""

    class _Clock:
        """현재 시각을 담는 객체"""

        now = 1000.0

    clock = _Clock()
    monkeypatch.setattr(mail_limits, "monotonic", lambda: clock.now)
    # 마지막 정리 시각도 이 시계에 맞추고, 끝나면 되돌림 → 다음 테스트로 넘어가지 않음
    monkeypatch.setattr(mail_limits._address_window, "_swept_at", clock.now)
    return clock


def _signup(client, email, username, password="S3cret-pass!"):
    """가입을 요청하는 함수"""
    return client.post("/auth/signup", json={"email": email, "username": username, "password": password})


def _resend(client, email, **kwargs):
    """인증 메일 재발송을 요청하는 함수"""
    return client.post("/auth/email/verify/resend", json={"email": email}, **kwargs)


def _reset(client, identifier, **kwargs):
    """비밀번호 재설정 메일을 요청하는 함수"""
    return client.post("/auth/password/reset-request", json={"identifier": identifier}, **kwargs)


def _find(client, email, **kwargs):
    """아이디 찾기를 요청하는 함수"""
    return client.post("/auth/username/find", json={"email": email}, **kwargs)


@pytest.mark.parametrize("request_mail", [_resend, _reset, _find])
async def test_mail_over_address_limit_is_rejected(client, smtp_outbox, request_mail):
    """대소문자를 바꿔도 같은 주소로 세고, 다른 주소에는 영향이 없는지 확인"""
    for _ in range(LIMIT):
        assert (await request_mail(client, EMAIL)).status_code == 202
    for address in (EMAIL, EMAIL.upper()):
        rejected = await request_mail(client, address)
        assert (rejected.status_code, rejected.json()) == (429, {"detail": "rate limit exceeded"})
    assert len(smtp_outbox) == LIMIT
    assert (await request_mail(client, "other@example.com")).status_code == 202


@pytest.mark.parametrize("request_mail", [_resend, _reset, _find])
async def test_limit_does_not_reveal_account(client, request_mail):
    """계정이 없는 주소도 같은 횟수에서 거부되는지 확인"""
    known = [(await request_mail(client, EMAIL)).status_code for _ in range(LIMIT + 2)]
    limiter.reset()  # IP별 분당 한도에 먼저 걸리지 않게 함
    unknown = [(await request_mail(client, "missing@example.com")).status_code for _ in range(LIMIT + 2)]
    assert known == unknown == [202] * LIMIT + [429] * 2


async def test_signup_mail_to_same_mailbox_is_limited(client, smtp_outbox):
    """대소문자만 다른 주소로 여러 번 가입해 한 메일함에 메일을 몰아 보낼 수 없는지 확인"""
    name = "mailboxowner"
    addresses = [f"{name[:n]}{name[n].upper()}{name[n + 1:]}@e.com" for n in range(LIMIT + 1)]
    codes = [(await _signup(client, a, f"bomber-{n}")).status_code for n, a in enumerate(addresses)]
    assert codes == [201] * LIMIT + [429]
    assert len(smtp_outbox) == LIMIT


async def test_rejected_passwords_do_not_use_up_signup(client):
    """비밀번호가 거부된 가입은 주소 한도에 세지 않는지 확인"""
    for _ in range(LIMIT + 1):
        assert (await _signup(client, "new@e.com", "new-user", "new-user-pass")).status_code == 422
    assert (await _signup(client, "new@e.com", "new-user")).status_code == 201


async def test_resend_does_not_block_signup(client):
    """남이 재발송 한도를 다 써도 그 주소의 주인이 가입할 수 있는지 확인"""
    for _ in range(LIMIT + 1):
        await _resend(client, "new@e.com")
    assert (await _signup(client, "new@e.com", "new-user")).status_code == 201


async def test_window_slides_instead_of_resetting(client, clock):
    """구간 경계 앞뒤로 몰아 보내도 어느 30분이든 한도를 넘지 않고, 거부된 요청은 세지 않는지 확인"""
    async def codes(count):
        """아이디 찾기를 count번 요청한 상태 코드 목록을 받는 함수"""
        return [(await _find(client, EMAIL)).status_code for _ in range(count)]

    start = clock.now
    assert await codes(1) == [202]
    clock.now = start + WINDOW - 1
    assert await codes(LIMIT) == [202] * (LIMIT - 1) + [429]
    limiter.reset()  # IP별 분당 한도에 먼저 걸리지 않게 함
    clock.now = start + WINDOW  # 첫 요청 하나만 30분이 지남
    assert await codes(2) == [202, 429]
    clock.now = start + 2 * WINDOW - 1  # 첫 요청 다음의 아홉 건이 30분이 지남
    assert await codes(LIMIT) == [202] * (LIMIT - 1) + [429]


async def test_expired_addresses_are_forgotten(client, clock):
    for n in range(10):
        await _find(client, f"someone-{n}@e.com")
    clock.now += WINDOW
    await _find(client, EMAIL)
    assert len(mail_limits._address_window._hits) == 1


async def test_reset_by_username_hides_delivery_limit(client, factory, smtp_outbox):
    """이메일로 한도를 채운 뒤 아이디로 요청하면, 응답은 평소와 같고 메일만 보내지 않는지 확인"""
    for _ in range(LIMIT):
        usual = await _reset(client, EMAIL)
    limited = await _reset(client, USERNAME)
    assert (limited.status_code, limited.content) == (usual.status_code, usual.content)
    assert len(smtp_outbox) == LIMIT
    # 토큰은 평소처럼 저장해 응답 시간 차이를 줄임
    async with factory() as s:
        assert await s.scalar(select(func.count()).select_from(PasswordReset)) == LIMIT + 1


async def test_new_reset_mail_is_sent_once_links_expire(client, clock, smtp_outbox):
    """한도를 다 써도, 받은 링크가 만료될 때는 새 메일을 받을 수 있는지 확인"""
    for _ in range(LIMIT):
        await _reset(client, EMAIL)
    clock.now += auth_reset.DEFAULT_RESET_TTL
    assert (await _reset(client, USERNAME)).status_code == 202
    assert len(smtp_outbox) == LIMIT + 1


def _mixed(client, n, **kwargs):
    """메일을 보내는 API를 번갈아, 매번 다른 주소로 요청하는 함수"""
    return (_resend, _reset, _find)[n % 3](client, f"someone-{n}@e.com", **kwargs)


async def test_mail_ip_limit_is_shared_by_all_mail_apis(client, proxied):
    assert (await _signup(client, "new@e.com", "new-user")).status_code == 201
    assert [(await _mixed(client, n)).status_code for n in range(19)] == [202] * 19
    rejected = [await _mixed(client, n) for n in range(3)] + [await _signup(client, "next@e.com", "next-user")]
    assert [(r.status_code, r.json()) for r in rejected] == [(429, {"detail": "rate limit exceeded"})] * 4


async def test_mail_ip_limit_counts_each_client_behind_proxy(client, proxied):
    busy, other = ({"X-Forwarded-For": ip} for ip in ("203.0.113.7", "203.0.113.8"))
    codes = [(await _mixed(client, n, headers=busy)).status_code for n in range(21)]
    assert codes == [202] * 20 + [429]
    assert (await _mixed(client, 0, headers=other)).status_code == 202


async def test_mail_ip_limit_is_off_without_proxy_setting(client, monkeypatch):
    """프록시 설정이 없으면 모든 사용자가 한 IP로 보이므로 IP 한도를 적용하지 않는지 확인"""
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "")
    assert {(await _mixed(client, n)).status_code for n in range(30)} == {202}


def _authorize(client, n, **kwargs):
    """SNS 제공자를 번갈아 로그인을 시작하는 함수"""
    return client.get(f"/auth/oauth/{('google', 'kakao', 'naver', 'github')[n % 4]}/authorize", **kwargs)


async def test_sns_start_limit_is_shared_by_providers(client, proxied):
    busy, other = ({"X-Forwarded-For": ip} for ip in ("203.0.113.7", "203.0.113.8"))
    codes = [(await _authorize(client, n, headers=busy)).status_code for n in range(21)]
    assert codes == [302] * 20 + [429]
    assert (await _authorize(client, 0, headers=other)).status_code == 302


async def test_sns_start_limit_is_off_without_proxy_setting(client, monkeypatch):
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "")
    assert {(await _authorize(client, n)).status_code for n in range(30)} == {302}


@pytest.mark.parametrize("value", ["", "many", "20", "20/hourly", "-1/hour"])
def test_invalid_limit_is_rejected(monkeypatch, value):
    monkeypatch.setenv("RATE_LIMIT_LOGIN", value)
    with pytest.raises(ValueError, match="RATE_LIMIT_LOGIN"):
        read_limit("RATE_LIMIT_LOGIN", "60/minute")


@pytest.mark.parametrize(
    ("name", "value"),
    [(f"RATE_LIMIT_{key}", "") for key in ("LOGIN", "RESET", "OAUTH", "MAIL_IP", "MAIL_ADDRESS")]
    # 메일 한도는 이동 구간 하나로만 세므로 여러 한도를 함께 쓸 수 없음
    + [("RATE_LIMIT_MAIL_IP", "20/hour;5/minute")],
)
def test_invalid_limit_stops_startup(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    result = subprocess.run([sys.executable, "-c", "import app.main"], capture_output=True, text=True)
    assert result.returncode != 0
    assert name in result.stderr.splitlines()[-1]
