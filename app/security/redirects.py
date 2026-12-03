"""로그인 뒤 보낼 주소가 허용 목록에 있는지 확인하는 파일 — open redirect 방어 (audit #2/#5)"""
from app.config import get_settings


def is_allowed_redirect(url: str) -> bool:
    """redirect할 url이 whitelist에 있는지 확인하는 함수, 있으면 True"""

    # open redirect: 검사 없이 redirect하면 공격자 사이트로 one-time code가 넘어갈 수 있음
    # 문자열이 정확히 같을 때만 허용, 비슷한 주소는 전부 거절
    #   (app.example.com.evil.com, https→http, path 추가, 뒤에 붙은 query·fragment)
    # 현재 redirect 주소는 요청이 아니라 env(OAUTH_REDIRECT_BASE)에서 만듦 → 잘못된 설정에 대한 이중 방어
    return url in get_settings().ALLOWED_REDIRECT_URIS
