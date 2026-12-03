"""POST /auth/username/find (아이디 찾기) — email을 받아 그 계정의 username을 메일로 보내는지 검증"""
import uuid

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import get_session, make_engine
from app.models import User
from app.routes.auth_find import router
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
    """SMTP로 보내는 대신 아이디 메일 발송 호출을 기록하기 위한 fixture, 반환값: (to, username) 목록"""
    calls = []

    async def _fake_send(to_email, username):
        """send_username_email 대신 호출 인자만 기록하는 가짜 함수"""
        calls.append((to_email, username))

    monkeypatch.setattr("app.routes.auth_find.send_username_email", _fake_send)
    return calls


@pytest_asyncio.fixture
async def client(factory):
    """auth_find 라우터만 붙인 앱에 요청하는 httpx 클라이언트를 만드는 fixture (rate limit 설정 없음)"""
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
async def test_find_by_email_emails_the_username(client, existing_user, sent):
    resp = await client.post("/auth/username/find", json={"email": existing_user["email"]})
    assert resp.status_code == 202
    # username은 메일함으로만 가고, 응답 body에는 절대 안 나옴
    assert existing_user["username"] not in resp.text
    assert len(sent) == 1
    assert sent[0] == (existing_user["email"], existing_user["username"])


@pytest.mark.asyncio
async def test_unknown_email_identical_body_no_send(client, existing_user, sent):
    # 모르는 email → 바이트까지 같은 일반 202 (enumeration 없음), 발송 없음
    known = await client.post("/auth/username/find", json={"email": existing_user["email"]})
    unknown = await client.post(
        "/auth/username/find", json={"email": f"nobody-{uuid.uuid4().hex[:8]}@e.com"}
    )
    assert unknown.status_code == 202
    assert unknown.json() == known.json()  # 호출자는 존재 여부를 구분 못 함
    assert len(sent) == 1  # 아는 email 조회만 발송


@pytest.mark.asyncio
async def test_email_present_but_no_username_no_send(client, factory, sent):
    # SNS id-only 계정: (검증된) email은 있지만 username 없음 → 찾아 줄 것이 없음
    email = f"{uuid.uuid4().hex[:12]}@e.com"
    async with factory() as s:
        s.add(User(email=email, username=None, password_hash=None))
        await s.commit()
    resp = await client.post("/auth/username/find", json={"email": email})
    assert resp.status_code == 202
    assert sent == []


@pytest.mark.asyncio
async def test_username_email_body_carries_username(monkeypatch):
    # 복구 메일은 username을 담고, 요청한 주소로 가야 함
    import app.email as email_mod

    monkeypatch.setenv("SMTP_HOST", "mailhog")
    monkeypatch.setenv("SMTP_PORT", "1025")
    monkeypatch.setenv("SMTP_FROM", "no-reply@auth.local")
    monkeypatch.delenv("SMTP_USER", raising=False)
    monkeypatch.setenv("SMTP_STARTTLS", "false")

    captured = {}

    async def fake_send(message, **kwargs):
        """aiosmtplib.send 대신 메일 본문과 수신자를 기록하는 가짜 함수"""
        captured["body"] = message.get_content()
        captured["to"] = message["To"]

    monkeypatch.setattr(email_mod.aiosmtplib, "send", fake_send)
    await email_mod.send_username_email("u@e.com", "myhandle")
    assert "myhandle" in captured["body"]
    assert captured["to"] == "u@e.com"
