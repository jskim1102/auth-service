"""phase5.ckpt1 #11 — POST /auth/password/reset-request 검증 (F7)"""
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import PasswordReset, User
from app.routes.auth_reset import _mask_email, router
from app.security.hashing import hash_password
from tests.test_migration import _async_test_url


@pytest_asyncio.fixture
async def factory():
    """테스트 DB에 붙는 session factory를 만드는 fixture"""
    # DB 격리는 conftest의 autouse _clean_db fixture가 한곳에서 처리
    engine = make_engine(_async_test_url())
    sf = async_sessionmaker(engine, expire_on_commit=False)
    yield sf
    await engine.dispose()


@pytest.fixture
def sent(monkeypatch):
    """SMTP로 보내는 대신 재설정 메일 발송 호출을 기록하기 위한 fixture, 반환값: (to, token) 목록"""
    calls = []

    async def _fake_send(to_email, token):
        """send_reset_email 대신 호출 인자만 기록하는 가짜 함수"""
        calls.append((to_email, token))

    monkeypatch.setattr("app.routes.auth_reset.send_reset_email", _fake_send)
    return calls


@pytest_asyncio.fixture
async def client(factory):
    """auth_reset 라우터만 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture"""
    app = FastAPI()
    app.include_router(router)

    async def _override_session():
        """운영 get_session 대신 테스트 DB 세션을 주는 의존성 함수"""
        async with factory() as s:
            yield s

    app.dependency_overrides[get_session] = _override_session
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


@pytest_asyncio.fixture
async def existing_user(factory):
    """email·username·비밀번호를 가진 local 사용자를 DB에 넣어 두는 fixture, 반환값: {email, username}"""
    email = f"{uuid.uuid4().hex[:12]}@e.com"
    username = f"u-{uuid.uuid4().hex[:8]}"
    async with factory() as s:
        s.add(User(email=email, username=username, password_hash=hash_password("OldPass1!")))
        await s.commit()
    return {"email": email, "username": username}


@pytest.mark.asyncio
async def test_reset_by_email_sends_and_hints(client, factory, existing_user, sent):
    # email로 조회 → 토큰 저장, 메일 발송, 202 + 마스킹 힌트 (#31)
    resp = await client.post(
        "/auth/password/reset-request", json={"identifier": existing_user["email"]}
    )
    assert resp.status_code == 202
    assert _mask_email(existing_user["email"]) in resp.json()["message"]
    async with factory() as s:
        user = (await s.execute(select(User).where(User.email == existing_user["email"]))).scalar_one()
        row = (await s.execute(select(PasswordReset).where(PasswordReset.user_id == user.id))).scalar_one()
    assert row.used is False and row.expires_at is not None
    assert len(sent) == 1
    sent_email, raw_token = sent[0]
    assert sent_email == existing_user["email"]
    assert row.token_hash != raw_token  # 원문이 아니라 해시로 저장


@pytest.mark.asyncio
async def test_reset_by_username_sends_and_hints(client, factory, existing_user, sent):
    # username으로 조회 (#31의 요점 — 아이디로 로그인하는 사용자가 email을 잊은 경우)
    resp = await client.post(
        "/auth/password/reset-request", json={"identifier": existing_user["username"]}
    )
    assert resp.status_code == 202
    assert _mask_email(existing_user["email"]) in resp.json()["message"]
    assert len(sent) == 1 and sent[0][0] == existing_user["email"]


async def test_email_reset_uses_only_email_owner(client, factory, existing_user, sent):
    """'@'가 든 identifier는 email 주인에게만 토큰이 가는지 확인 (같은 문자열의 username을 가진 다른 사용자 무시)"""
    email = existing_user["email"]
    async with factory.begin() as s:
        owner_id = await s.scalar(select(User.id).where(User.email == email))
        s.add(User(username=email, email="legacy@example.com"))

    response = await client.post("/auth/password/reset-request", json={"identifier": email})
    assert response.status_code == 202
    assert [address for address, _ in sent] == [email]
    async with factory() as s:
        assert (await s.scalars(select(PasswordReset.user_id))).one() == owner_id


@pytest.mark.asyncio
async def test_mask_email_format():
    # 규칙: 첫 글자 + 남은 local 글자마다 '*' 하나, 도메인은 그대로
    # local "sample"은 6글자 → 1 + 별 5개
    assert _mask_email("sample@email.com") == "s" + "*" * 5 + "@email.com"
    assert _mask_email("a@e.com") == "a@e.com"  # local 1글자는 그대로
    assert _mask_email("ab@x.io") == "a*@x.io"


@pytest.mark.asyncio
async def test_unknown_identifier_generic_202_no_hint(client, factory, sent):
    # option-a: 모르는 identifier → 일반 202, 힌트·토큰·발송 없음
    resp = await client.post(
        "/auth/password/reset-request", json={"identifier": f"nobody-{uuid.uuid4().hex[:8]}"}
    )
    assert resp.status_code == 202
    assert "@" not in resp.json()["message"]  # 마스킹 email 노출 없음
    async with factory() as s:
        rows = (await s.execute(select(PasswordReset))).scalars().all()
    assert rows == [] and sent == []


@pytest.mark.asyncio
async def test_sns_id_only_account_no_email_generic_202_no_hint(client, factory, sent):
    # option-a: email 없는 계정(SNS id-only) → 일반 202, 힌트·발송 없음
    username = f"sns-{uuid.uuid4().hex[:8]}"
    async with factory() as s:
        s.add(User(email=None, username=username, password_hash=None))
        await s.commit()
    resp = await client.post("/auth/password/reset-request", json={"identifier": username})
    assert resp.status_code == 202
    assert "@" not in resp.json()["message"]
    async with factory() as s:
        rows = (await s.execute(select(PasswordReset))).scalars().all()
    assert rows == [] and sent == []


# --- #30: app.email.send_reset_email의 SMTP 인증·STARTTLS를 env로 제어 -----------------
@pytest.mark.asyncio
async def test_email_mailhog_default_no_auth_no_tls(monkeypatch):
    # 기본값(SMTP_USER/PASSWORD 없음, STARTTLS off) → MailHog 경로: 인증 인자 없음, start_tls False
    # aiosmtplib.send 전송을 mock해서 인자를 기록
    import app.email as email_mod

    monkeypatch.setenv("SMTP_HOST", "mailhog")
    monkeypatch.setenv("SMTP_PORT", "1025")
    monkeypatch.setenv("SMTP_FROM", "no-reply@auth.local")
    monkeypatch.setenv("APP_BASE_URL", "http://localhost:5176")
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.delenv("SMTP_PASSWORD", raising=False)
    monkeypatch.setenv("SMTP_STARTTLS", "false")

    captured = {}

    async def fake_send(message, **kwargs):
        """aiosmtplib.send 대신 전송 인자(kwargs)를 기록하는 가짜 함수"""
        captured.update(kwargs)

    monkeypatch.setattr(email_mod.aiosmtplib, "send", fake_send)
    await email_mod.send_reset_email("u@e.com", "tok")
    assert captured["hostname"] == "mailhog" and captured["port"] == 1025
    assert captured["start_tls"] is False
    assert "username" not in captured and "password" not in captured


@pytest.mark.asyncio
async def test_email_body_contains_clickable_reset_link(monkeypatch):
    # #32: 메일 본문에 클릭 가능한 {APP_BASE_URL}/reset?token=<t> 링크가 있어야 함
    # (SPA /reset 화면이 토큰을 미리 채움) — 토큰 원문만 있으면 안 됨
    import app.email as email_mod

    monkeypatch.setenv("SMTP_HOST", "mailhog")
    monkeypatch.setenv("SMTP_PORT", "1025")
    monkeypatch.setenv("SMTP_FROM", "no-reply@auth.local")
    monkeypatch.setenv("APP_BASE_URL", "https://app.example.com")
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.setenv("SMTP_STARTTLS", "false")

    sent_message = {}

    async def fake_send(message, **kwargs):
        """aiosmtplib.send 대신 메일 본문을 기록하는 가짜 함수"""
        sent_message["body"] = message.get_content()

    monkeypatch.setattr(email_mod.aiosmtplib, "send", fake_send)
    await email_mod.send_reset_email("u@e.com", "TOK123")
    body = sent_message["body"]
    assert "https://app.example.com/reset?token=TOK123" in body
    assert "TOK123" in body  # 직접 입력용 토큰 원문도 여전히 있음


@pytest.mark.asyncio
async def test_email_real_smtp_passes_auth_and_starttls(monkeypatch):
    # Gmail 방식: SMTP_USER/PASSWORD 설정 + STARTTLS true → send에 username·password·start_tls=True 전달
    import app.email as email_mod

    monkeypatch.setenv("SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_FROM", "you@gmail.com")
    monkeypatch.setenv("APP_BASE_URL", "http://localhost:5176")
    monkeypatch.setenv("SMTP_USER", "you@gmail.com")
    monkeypatch.setenv("SMTP_PASSWORD", "app-password")
    monkeypatch.setenv("SMTP_STARTTLS", "true")

    captured = {}

    async def fake_send(message, **kwargs):
        """aiosmtplib.send 대신 전송 인자(kwargs)를 기록하는 가짜 함수"""
        captured.update(kwargs)

    monkeypatch.setattr(email_mod.aiosmtplib, "send", fake_send)
    await email_mod.send_reset_email("u@e.com", "tok")
    assert captured["hostname"] == "smtp.gmail.com" and captured["port"] == 587
    assert captured["start_tls"] is True
    assert captured["username"] == "you@gmail.com" and captured["password"] == "app-password"
