"""phase3.ckpt0 #16 — Settings가 운영 계약을 env에서 읽고 fallback이 없는지 검증 (F12)"""
import pytest
from pydantic import ValidationError

from app.config import Settings

# 운영 계약을 모두 채운 유효한 env, 목록 값은 env에서 쉼표로 구분
VALID_ENV = {
    "DATABASE_URL": "postgresql+asyncpg://postgres:postgres@postgres:5432/auth",
    "ALLOWED_REDIRECT_URIS": "http://localhost:5176/auth/callback,https://app.example.com/cb",
    "CORS_ORIGINS": "http://localhost:5176,https://app.example.com",
}


def _build():
    """실제 .env를 읽지 않고 env 변수만으로 Settings를 만들기 위한 함수"""
    # _env_file=None: 실제 .env와 분리 → .env에 우연히 있는 값이 아니라 순수 env 계약(fallback 없음)을 검사
    return Settings(_env_file=None)


def test_loads_all_three_keys_from_env(monkeypatch):
    for k, v in VALID_ENV.items():
        monkeypatch.setenv(k, v)
    s = _build()
    assert s.DATABASE_URL == VALID_ENV["DATABASE_URL"]


def test_lists_parse_to_multiple_entries(monkeypatch):
    for k, v in VALID_ENV.items():
        monkeypatch.setenv(k, v)
    s = _build()
    assert s.ALLOWED_REDIRECT_URIS == [
        "http://localhost:5176/auth/callback",
        "https://app.example.com/cb",
    ]
    assert s.CORS_ORIGINS == ["http://localhost:5176", "https://app.example.com"]


@pytest.mark.parametrize("missing", list(VALID_ENV.keys()))
def test_missing_key_raises_no_fallback(monkeypatch, missing):
    """키가 하나라도 없으면 예외여야 함 — 하드코딩 기본값으로 앱이 계속 도는 일 없음 (F12)"""
    for k, v in VALID_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv(missing, raising=False)
    with pytest.raises(ValidationError):
        _build()


def test_test_database_url_is_not_part_of_settings(monkeypatch):
    """TEST_DATABASE_URL은 테스트 전용 인프라 — 앱의 운영 Settings 계약에 절대 없음"""
    for k, v in VALID_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("TEST_DATABASE_URL", "postgresql+asyncpg://postgres:postgres@localhost:5435/auth")
    s = _build()
    assert not hasattr(s, "TEST_DATABASE_URL")
