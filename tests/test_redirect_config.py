"""phase3.ckpt0 #17 — redirect whitelist 검증 (open redirect 방어, audit #2/#5)"""
import pytest

from app.security.redirects import is_allowed_redirect

WHITELIST = "https://app.example.com/auth/callback,https://web.example.com/cb"


@pytest.fixture(autouse=True)
def _set_whitelist(monkeypatch):
    """모든 테스트 전에 항목 두 개짜리 whitelist env를 설정하고 Settings 캐시를 비우는 fixture"""
    # Settings가 env에서 목록을 읽음 → 알려진 두 항목짜리 whitelist 설정
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@h:5432/d")
    monkeypatch.setenv("ALLOWED_REDIRECT_URIS", WHITELIST)
    monkeypatch.setenv("CORS_ORIGINS", "https://app.example.com")
    # get_settings는 lru_cache됨 — 캐시를 비워 각 테스트가 새 env를 보게 함
    from app.config import get_settings
    get_settings.cache_clear()


def test_exact_whitelisted_urls_allowed():
    assert is_allowed_redirect("https://app.example.com/auth/callback") is True
    assert is_allowed_redirect("https://web.example.com/cb") is True


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.com",                              # path 없음
        "https://app.example.com/auth/callback/extra",          # path 조각 추가
        "https://app.example.com/auth/callback?next=evil",      # 뒤에 붙은 query
        "https://app.example.com/auth/callback#frag",           # 뒤에 붙은 fragment
        "https://app.example.com.evil.com/auth/callback",       # host 뒤 덧붙이기 트릭
        "https://evil.com/auth/callback",                       # 다른 host
        "https://evilapp.example.com/auth/callback",            # host 앞 덧붙이기 트릭
        "http://app.example.com/auth/callback",                 # scheme을 http로 바꿈
        "https://app.example.com:443/auth/callback",            # 명시적 port (문자열 불일치)
        "https://app.example.com/auth/callback ",               # 뒤 공백
        "//app.example.com/auth/callback",                      # scheme 생략(scheme-relative)
        "",                                                     # 빈 값
        "https://web.example.com/cb/",                          # 끝 슬래시
    ],
)
def test_near_miss_urls_rejected(url):
    assert is_allowed_redirect(url) is False
