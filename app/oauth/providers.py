"""네이버·카카오·구글·깃허브의 OAuth 설정과 HTTP 통신을 맡는 파일 (F8)"""
import os
from dataclasses import dataclass

import httpx

SUPPORTED = ("naver", "kakao", "google", "github")

# 깃허브는 공개로 해 둔 주소가 아니면 /user에 email을 주지 않음
# → 기본 주소와 깃허브의 검증 여부는 이 주소에서 따로 읽음 (scope user:email 필요)
GITHUB_EMAILS_URL = "https://api.github.com/user/emails"


class ProviderError(Exception):
    """provider가 에러나 잘못된 payload를 돌려줬음을 알리기 위한 예외 (HTTP 200 안의 에러 포함)"""


@dataclass(frozen=True)
class Provider:
    """provider 하나의 OAuth 설정을 담는 불변 값 객체"""

    name: str
    authorize_url: str  # 사용자를 보낼 동의(로그인) 화면
    token_url: str  # authorization code → provider access token 교환 (서버 간 호출)
    userinfo_url: str  # provider access token으로 프로필 조회
    default_scope: str  # 내장 scope, 배포별로 {NAME}_SCOPE env로 덮어쓸 수 있음

    # 아래 세 값은 읽을 때마다 env에서 가져옴, 없어도 앱 시작은 막지 않음
    # client_id·client_secret은 없으면 빈 문자열로 요청이 나가고, scope는 없으면 기본 scope
    @property
    def client_id(self) -> str:
        """provider 개발자 콘솔에서 받은 client id를 env {NAME}_CLIENT_ID에서 읽는 property, 없으면 빈 문자열("")"""
        return os.environ.get(f"{self.name.upper()}_CLIENT_ID", "")

    @property
    def client_secret(self) -> str:
        """토큰 교환 때 쓰는 client secret을 env {NAME}_CLIENT_SECRET에서 읽는 property, 없으면 빈 문자열("")"""
        return os.environ.get(f"{self.name.upper()}_CLIENT_SECRET", "")

    @property
    def scope(self) -> str:
        """동의 화면에서 요청할 권한 범위를 정하는 property, env {NAME}_SCOPE가 있으면 그 값, 없으면 기본값"""
        # {NAME}_SCOPE가 기본값을 덮어씀, ""로 두면 scope 생략
        # 예: 카카오 심사 전 앱은 account_email을 요청할 수 없음 → 기본 scope가 비어 있고
        #   authorize URL에서 scope 파라미터를 빼면 → 앱 기본 동의 항목 사용 → 사용자 id만, email 없음
        return os.environ.get(f"{self.name.upper()}_SCOPE", self.default_scope)


# provider 이름 → 설정, get_provider()로만 조회
_REGISTRY = {
    "naver": Provider(
        "naver",
        "https://nid.naver.com/oauth2.0/authorize",
        "https://nid.naver.com/oauth2.0/token",
        "https://openapi.naver.com/v1/nid/me",
        default_scope="name email",
    ),
    "kakao": Provider(
        "kakao",
        "https://kauth.kakao.com/oauth/authorize",
        "https://kauth.kakao.com/oauth/token",
        "https://kapi.kakao.com/v2/user/me",
        # 기본은 비어 있음: 심사 전 앱이 account_email을 요청하면 authorize에서 invalid_scope
        # 카카오 비즈 앱 심사 후 KAKAO_SCOPE=account_email로 설정
        default_scope="",
    ),
    "google": Provider(
        "google",
        "https://accounts.google.com/o/oauth2/v2/auth",
        "https://oauth2.googleapis.com/token",
        "https://openidconnect.googleapis.com/v1/userinfo",
        default_scope="openid email profile",
    ),
    "github": Provider(
        "github",
        "https://github.com/login/oauth/authorize",
        "https://github.com/login/oauth/access_token",
        "https://api.github.com/user",
        # user:email이 있어야 /user/emails를 읽을 수 있음
        # 빼도 로그인은 됨 → email 없이 깃허브 id만 (심사 전 카카오와 같음)
        default_scope="read:user user:email",
    ),
}


def get_provider(name: str) -> Provider | None:
    """URL 경로의 provider 이름으로 설정을 찾는 함수, 지원하지 않는 이름이면 None"""
    return _REGISTRY.get(name)


async def exchange_code(provider: Provider, code: str, code_verifier: str, redirect_uri: str) -> dict:
    """callback으로 받은 authorization code를 provider 토큰으로 바꾸기 위한 함수"""

    # 서버 → provider로 직접 POST (브라우저를 거치지 않는 back-channel)
    # - client_secret과 code_verifier를 함께 보냄 → code만 훔친 쪽은 교환 불가
    # - redirect_uri는 authorize 때와 같아야 함 (OAuth 규칙)
    # 이 함수와 fetch_userinfo만 provider와 통신 → 테스트는 이 HTTP 경계만 mock
    async with httpx.AsyncClient(timeout=10) as client:
        try:
            resp = await client.post(
                provider.token_url,
                # 깃허브 토큰 endpoint는 JSON을 요청하지 않으면 form 형식으로 답함 → 항상 JSON 요청
                # (나머지 provider는 이 header와 상관없이 JSON으로 답함)
                headers={"Accept": "application/json"},
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "code_verifier": code_verifier,
                    "client_id": provider.client_id,
                    "client_secret": provider.client_secret,
                    "redirect_uri": redirect_uri,
                },
            )
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPError as exc:
            raise ProviderError(f"token exchange failed: {exc}") from exc
        except ValueError as exc:
            raise ProviderError(f"token response not JSON: {exc}") from exc


async def fetch_userinfo(provider: Provider, access_token: str) -> dict:
    """provider access token으로 사용자 프로필을 가져와 공통 형식으로 바꾸는 함수"""
    async with httpx.AsyncClient(timeout=10) as client:
        try:
            resp = await client.get(
                provider.userinfo_url,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPError as exc:
            raise ProviderError(f"userinfo fetch failed: {exc}") from exc
        except ValueError as exc:
            raise ProviderError(f"userinfo not JSON: {exc}") from exc
        if provider.name == "github" and isinstance(data, dict):
            data = {**data, "emails": await _github_emails(client, access_token)}
    return _normalize_userinfo(provider.name, data)


async def _github_emails(client: httpx.AsyncClient, access_token: str) -> list:
    """깃허브의 email 목록을 읽는 함수, 읽지 못하면 빈 목록([])"""

    # 읽지 못해도(user:email 미동의, API 오류) 로그인을 실패시키지 않음
    # → 깃허브 id로는 이미 식별됨 → email 없는 id-only 로그인, 다음 로그인 때 검증된 주소를 채움
    try:
        resp = await client.get(
            GITHUB_EMAILS_URL,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        resp.raise_for_status()
        emails = resp.json()
    except (httpx.HTTPError, ValueError):
        return []
    return emails if isinstance(emails, list) else []


# provider가 "이메일 검증됨"으로 보낼 수 있는 참 값들, bool()이 아니라 명시적 집합으로 판단
# 이유: bool("false") == True → 문자열 "false"가 검증된 이메일 관문을 통과해 버림
_VERIFIED_TRUE = {True, "true", "True", "TRUE", 1, "1"}


def _is_verified(value) -> bool:
    """provider의 email 검증 값이 명시적 참 값인지 판정하는 함수 (계정 합치기 관문이라 엄격하게)"""
    return value in _VERIFIED_TRUE


def _naver_username_hint(response: dict, email: object) -> str | None:
    """네이버 프로필에서 아이디 후보를 고르기 위한 함수, 쓸 값이 없으면 None"""

    # 네이버는 로그인 아이디를 직접 주지 않음 → @naver.com email의 local part가 실제 아이디에 가장 가까움
    if isinstance(email, str):
        local, separator, domain = email.strip().rpartition("@")
        if separator and local and domain.lower() == "naver.com":
            return local

    # 아니면 nickname → name 순 → SNS 전용 계정이 내부 숫자 id로만 남지 않게
    for key in ("nickname", "name"):
        value = response.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _normalize_userinfo(provider_name: str, data: dict) -> dict:
    """provider별 원본 userinfo를 {provider_uid, email, email_verified, ...}로 바꾸는 함수"""

    # provider가 HTTP 200으로 에러·빈 payload를 줄 수 있음 → uid가 없으면 ProviderError (callback이 400으로 처리)
    #   검사 없이 dict에 접근하면 KeyError → 500이 됨
    if provider_name == "google":
        # 구글 OIDC userinfo: {sub, email, email_verified, ...}
        uid = data.get("sub")
        if not uid:
            raise ProviderError("google userinfo missing sub")
        return {
            "provider_uid": str(uid),
            "email": data.get("email"),
            "email_verified": _is_verified(data.get("email_verified")),
        }
    if provider_name == "kakao":
        # 카카오: {id, kakao_account: {email, is_email_valid, is_email_verified, profile: {nickname}, ...}}
        uid = data.get("id")
        if not uid:
            raise ProviderError("kakao userinfo missing id")
        account = data.get("kakao_account") or {}
        profile = account.get("profile") or {}
        return {
            "provider_uid": str(uid),
            "email": account.get("email"),
            # is_email_valid가 거짓이면 그 email이 다른 카카오 계정으로 넘어간 것 → 지금 주인이 아닐 수 있음
            "email_verified": (
                _is_verified(account.get("is_email_valid")) and _is_verified(account.get("is_email_verified"))
            ),
            # 앱의 profile_nickname 동의 항목이 켜져 있을 때만 있음 (KAKAO_SCOPE=profile_nickname)
            # users.username을 채우는 데 사용
            "nickname": profile.get("nickname") or None,
        }
    if provider_name == "naver":
        # 네이버: 성공 시 {response:{id,email,...}}로 감싸서 줌
        # 인증 실패·취소 시엔 HTTP 200 + {resultcode!="00", message, response 없음}
        if data.get("resultcode") not in (None, "00"):
            raise ProviderError(f"naver auth failed: {data.get('message') or data.get('resultcode')}")
        response = data.get("response") or {}
        uid = response.get("id")
        if not uid:
            raise ProviderError("naver userinfo missing response.id")
        email = response.get("email")
        return {
            "provider_uid": str(uid),
            "email": email,
            # 네이버는 사용자가 바꿀 수 있는 연락처 이메일을 줌 → 소유 검증 안 된 값으로 취급
            # → 네이버 이메일은 계정 찾기·합치기·users.email에 절대 안 쓰임
            "email_verified": False,
            "username_hint": _naver_username_hint(response, email),
        }
    if provider_name == "github":
        # 깃허브 /user: {id, login, ...}, email은 /user/emails에서: [{email, primary, verified, visibility}]
        # 기본(primary) 주소 하나만 사용, 깃허브가 검증한 주소일 때만 계정 합치기에 쓰임
        # /user의 공개 email은 검증 여부를 알 수 없어 쓰지 않음
        uid = data.get("id")
        if not uid:
            raise ProviderError("github userinfo missing id")
        primary = next(
            (e for e in data.get("emails") or [] if isinstance(e, dict) and e.get("primary")),
            {},
        )
        login = data.get("login")
        return {
            "provider_uid": str(uid),
            "email": primary.get("email"),
            "email_verified": _is_verified(primary.get("verified")),
            "username_hint": login.strip() if isinstance(login, str) and login.strip() else None,
        }
    raise ValueError(f"unknown provider for userinfo normalization: {provider_name}")
