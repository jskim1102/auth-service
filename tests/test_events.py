"""보안 이벤트 로그와 프록시 IP 설정 검증"""
import json
import subprocess
import sys
from datetime import datetime

import pytest
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.db import make_engine
from app.security.events import log_event
from app.security.middleware import trusted_proxies
from tests.test_migration import _async_test_url


def test_event_is_one_json_line_on_stdout():
    # 컨테이너처럼 stdout이 파일·파이프에 연결된 별도 프로세스 — 강제 종료돼도 이미 쓴 줄은 남아야 함
    script = (
        "import os\n"
        "from starlette.requests import Request\n"
        "from app.security.events import log_event\n"
        "log_event('login_failed', Request({'type': 'http', 'client': ('203.0.113.7', 1)}), 7)\n"
        "os._exit(0)\n"
    )
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True).stdout
    line, = out.splitlines()
    event = json.loads(line)
    assert datetime.fromisoformat(event.pop("ts")).utcoffset().total_seconds() == 0
    assert event == {"event": "login_failed", "ip": "203.0.113.7", "user_id": 7}


@pytest.mark.parametrize(("peer", "expected"), [
    ("10.0.0.2", "203.0.113.7"),       # 신뢰하는 프록시 → 프록시가 전달한 실제 IP
    ("198.51.100.9", "198.51.100.9"),  # 신뢰하지 않는 주소 → 헤더를 무시하고 접속 IP
])
async def test_event_ip_follows_trusted_proxy_only(security_events, peer, expected):
    app = FastAPI()

    @app.get("/")
    async def _route(request: Request):
        """이벤트 하나를 남기는 가짜 라우트"""
        log_event("login_failed", request)

    proxied = ProxyHeadersMiddleware(app, trusted_hosts="10.0.0.0/8")
    transport = ASGITransport(app=proxied, client=(peer, 1234))
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        await client.get("/", headers={"X-Forwarded-For": "203.0.113.7"})
    assert [e["ip"] for e in security_events] == [expected]


def test_trusted_proxies_reads_ips_and_networks(monkeypatch):
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "10.0.0.2, 172.18.0.0/16")
    assert trusted_proxies() == ["10.0.0.2", "172.18.0.0/16"]


@pytest.mark.parametrize("value", [None, "", " "])
def test_missing_proxy_setting_warns(monkeypatch, caplog, value):
    if value is None:
        monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
    else:
        monkeypatch.setenv("FORWARDED_ALLOW_IPS", value)
    assert trusted_proxies() == []
    assert "FORWARDED_ALLOW_IPS" in caplog.text


# uvicorn은 아래 값을 경고 없이 무시하거나("127.0.0.1/8") 모든 주소를 믿음("*", "0.0.0.0/0")
@pytest.mark.parametrize("value", ["*", "0.0.0.0/0", "::/0", "nginx", "127.0.0.1/8", "10.0.0.2,bad"])
def test_invalid_proxy_setting_is_rejected(monkeypatch, value):
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", value)
    with pytest.raises(ValueError, match="FORWARDED_ALLOW_IPS"):
        trusted_proxies()


def test_invalid_proxy_setting_stops_startup(monkeypatch):
    monkeypatch.setenv("FORWARDED_ALLOW_IPS", "*")
    result = subprocess.run([sys.executable, "-c", "import app.main"], capture_output=True, text=True)
    assert result.returncode != 0
    assert "FORWARDED_ALLOW_IPS" in result.stderr.splitlines()[-1]


async def test_db_error_message_hides_parameters():
    # 처리되지 않은 DB 에러는 로그에 그대로 남음 → 로그인 입력값이 들어가면 안 됨
    engine = make_engine(_async_test_url())
    async with AsyncSession(engine) as session:
        with pytest.raises(DBAPIError) as caught:
            await session.execute(text("SELECT CAST(:v AS text)"), {"v": "victim@e.com\x00"})
    await engine.dispose()
    assert "victim@e.com" not in str(caught.value)
