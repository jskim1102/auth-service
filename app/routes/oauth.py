"""네이버·카카오·구글 SNS 로그인 라우트 — authorize → callback → exchange (F8)"""
import base64
import hashlib
import os
import secrets
import urllib.parse as urlparse
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import AuthIdentity, OAuthCode, OAuthState, User
from app.oauth.providers import ProviderError, exchange_code, fetch_userinfo, get_provider
from app.refresh import _is_retryable, issue_refresh
from app.routes.auth_local import _cookie_secure, _set_refresh_cookie
from app.security.events import log_event
from app.security.middleware import limiter, oauth_limit, proxy_configured
from app.security.redirects import is_allowed_redirect
from app.tokens import issue_access

router = APIRouter(prefix="/auth/oauth", tags=["oauth"])

# authorize를 시작한 브라우저를 표시하는 쿠키 이름 (값 = 랜덤 nonce, DB엔 그 해시)
BROWSER_COOKIE = "oauth_browser_nonce"

DEFAULT_STATE_TTL = 60 * 10  # 10분 — authorize→callback 허용 시간
DEFAULT_CODE_TTL = 60 * 2  # 2분 — callback→exchange 허용 시간 (one-time code)


def _hash(raw: str) -> str:
    """state·nonce·one-time code 원문을 DB 저장·조회용 sha256 hex로 바꾸는 함수"""
    return hashlib.sha256(raw.encode()).hexdigest()


def _state_ttl() -> int:
    """state 수명(초)을 env OAUTH_STATE_TTL에서 읽는 함수, 미설정 시 10분"""
    return int(os.environ.get("OAUTH_STATE_TTL", DEFAULT_STATE_TTL))


def _code_ttl() -> int:
    """one-time code 수명(초)을 env OAUTH_CODE_TTL에서 읽는 함수, 미설정 시 2분"""
    return int(os.environ.get("OAUTH_CODE_TTL", DEFAULT_CODE_TTL))


async def _consume_state(session: AsyncSession, state_hash: str, provider: str, browser_hash: str):
    """callback에서 state를 한 번만 쓰도록 소비하고 PKCE verifier를 꺼내는 함수, 실패하면 None"""

    # 조건부 UPDATE ... RETURNING 한 문장 (SELECT 후 UPDATE 아님)
    # → 같은 state로 동시에 온 callback 중 정확히 하나만 성공
    stmt = (
        update(OAuthState)
        .where(
            OAuthState.state_hash == state_hash,
            OAuthState.browser_hash == browser_hash,
            OAuthState.provider == provider,
            OAuthState.used.is_(False),
            OAuthState.expires_at > func.now(),
        )
        .values(used=True)
        .returning(OAuthState.code_verifier)
        # 지우면 안 됨: 동시 요청이 겹칠 때 verifier 자리에 id를 돌려줄 수 있음 (auth_reset.reset 참고)
        .execution_options(synchronize_session=False)
    )

    # 원래 시도 + deadlock·serialization 재시도 1회 (#10/#15 계열)
    for _ in range(2):
        try:
            won = (await session.execute(stmt)).first()
            await session.commit()
            return won[0] if won is not None else None
        except DBAPIError as exc:
            await session.rollback()
            if not _is_retryable(exc):
                raise
    # 재시도 가능한 에러가 두 번 연속 → 소비 실패로 취급
    return None


def _pkce_pair() -> tuple[str, str]:
    """PKCE S256용 (code_verifier, code_challenge) 쌍을 만드는 함수"""

    # PKCE: authorization code를 가로채도 그것만으로는 토큰으로 못 바꾸게 하는 장치
    # - authorize 때: challenge(verifier의 SHA256)만 provider에 보내고, verifier는 oauth_states에 보관
    # - 토큰 교환 때: verifier 원문을 보냄 → provider가 해시해서 challenge와 비교
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return verifier, challenge


def _callback_uri(request: Request, provider_name: str) -> str:
    """provider가 사용자를 돌려보낼 이 서비스의 callback 주소를 만드는 함수"""

    # 결정적인 OAUTH_REDIRECT_BASE를 우선 사용 (provider에 등록한 주소와 일치해야 함)
    # 없으면 요청의 base URL로 대체
    base = (os.environ.get("OAUTH_REDIRECT_BASE") or str(request.base_url)).rstrip("/")
    return f"{base}/auth/oauth/{provider_name}/callback"


# GET /auth/oauth/{provider}/authorize — 1단계, 브라우저 이동으로 호출
@router.get("/{provider}/authorize")
# 시작할 때마다 oauth_states에 row가 쌓임 → IP별로 제한
# - shared_limit: limit은 URL마다 따로 세므로 제공자를 바꿔 가며 네 배까지 통과함
# - 프록시 설정이 없으면 모든 사용자가 한 IP로 보여 서로를 막게 됨 → 적용하지 않음
@limiter.shared_limit(oauth_limit, scope="oauth-authorize", exempt_when=lambda: not proxy_configured())
async def authorize(
    provider: str,
    request: Request,
    reprompt: bool = False,  # 네이버만 해당, 동의 화면을 다시 띄움
    session: AsyncSession = Depends(get_session),
):
    """SNS 로그인을 시작해 provider 동의 화면으로 보내는 엔드포인트"""
    prov = get_provider(provider)
    if prov is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unsupported provider")

    # 1) 랜덤 값 생성
    #    state: 이번 로그인 시도를 식별, provider가 callback에 그대로 돌려줌
    #    browser_nonce: 이 브라우저에만 쿠키로 심는 값
    raw_state = secrets.token_urlsafe(32)
    browser_nonce = secrets.token_urlsafe(32)
    ttl = _state_ttl()
    code_verifier, code_challenge = _pkce_pair()

    # 2) state 저장 (해시만) + commit
    #    state와 nonce를 함께 묶어 두는 이유 = 로그인 CSRF 방지
    #    - 로그인 CSRF: 공격자가 자기 계정으로 authorize를 시작해 얻은 callback URL(code+state)을
    #      피해자 브라우저에서 열게 함 → 피해자가 공격자 계정으로 로그인된 채 정보를 입력하게 됨
    #    - state만으로는 "이 서비스가 발급한 state"인지만 확인됨, nonce 쿠키까지 맞아야
    #      "이 브라우저가 시작한 로그인"임이 확인됨 → 피해자 브라우저엔 공격자의 nonce 쿠키가 없음
    session.add(
        OAuthState(
            state_hash=_hash(raw_state),
            browser_hash=_hash(browser_nonce),
            code_verifier=code_verifier,
            provider=provider,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=ttl),
            used=False,
        )
    )
    await session.commit()

    # 3) provider 동의 화면 URL 만들기
    params = {
        "response_type": "code",
        "client_id": prov.client_id,
        "redirect_uri": _callback_uri(request, provider),
        "state": raw_state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }

    # scope가 비면 파라미터 자체를 뺌 — 빈 `scope=`는 카카오가 invalid_scope로 거절
    # scope 없이 보내면 카카오는 앱 기본 동의 항목을 써서 사용자 id만 줌(email 없음) → id-only 가입 (#26/#27)
    # scope가 필요한 provider(구글·네이버)는 그대로 보냄
    if prov.scope:
        params["scope"] = prov.scope

    # 계정 다시 고르기 — 없으면 브라우저에 남은 provider 로그인(예: 1번 계정)으로 묻지 않고 바로 돌아옴
    #   → 우리 서비스에서 로그아웃한 뒤 2번 계정으로 들어갈 수 없음 (2026-12-14)
    #   구글·깃허브: prompt=select_account — 계정 선택 화면
    #   카카오: prompt=login — 늘 카카오 로그인 화면 (select_account는 세션이 있으면 자동 로그인할 수 있음)
    #   네이버: 계정 선택이 없음 → auth_type=reauthenticate — 늘 아이디·비밀번호 다시 입력
    if provider in ("google", "github"):
        params["prompt"] = "select_account"
    elif provider == "kakao":
        params["prompt"] = "login"
    elif provider == "naver":
        # 네이버는 프로필 항목 선택에 scope를 무시하고, 사용자가 예전에 거부한 걸 기억함
        # 문서화된 reprompt 모드가 1회성 복구 경로 — auth_type은 값 하나라 복구 때는 reprompt만 보냄
        params["auth_type"] = "reprompt" if reprompt else "reauthenticate"

    consent_url = f"{prov.authorize_url}?{urlparse.urlencode(params)}"

    # 4) 302 + nonce 쿠키
    #    path=/auth/oauth: /auth/oauth 아래 요청(authorize·callback·exchange)에만 전송, 다른 /auth/*에는 안 감
    #    max_age=state 수명과 같음
    #    samesite="lax": provider 사이트에서 돌아오는 callback은 cross-site top-level GET 이동
    #      → Lax는 이 경우 쿠키를 보냄 (Strict였다면 안 보내서 callback이 항상 실패)
    #    httponly: JS로 읽을 필요 없음
    response = RedirectResponse(consent_url, status_code=status.HTTP_302_FOUND)
    response.set_cookie(
        BROWSER_COOKIE, browser_nonce, max_age=ttl, path=router.prefix,
        httponly=True, samesite="lax", secure=_cookie_secure(),
    )
    return response


def _success_redirect() -> str:
    """로그인 성공 뒤 one-time code를 전달할 host 주소를 정하는 함수"""

    # 요청으로 받은 주소를 쓰면 open redirect가 됨 → env OAUTH_REDIRECT_BASE에서 만듦
    # 없으면 "/auth/callback" (상대 경로), 결과는 callback에서 whitelist로 확인
    base = (os.environ.get("OAUTH_REDIRECT_BASE") or "").rstrip("/")
    return f"{base}/auth/callback"


def _callback_redirect(location: str) -> RedirectResponse:
    """callback을 끝내며 host로 302 이동시키고 브라우저 nonce 쿠키를 지우는 함수"""
    response = RedirectResponse(location, status_code=status.HTTP_302_FOUND)

    # nonce는 이 로그인 시도에서만 씀 → 성공·합치기 거절 모두 삭제
    # path가 설정 때와 같아야 지워짐 (브라우저는 이름·도메인·경로로 쿠키를 구별)
    response.delete_cookie(
        BROWSER_COOKIE, path=router.prefix, httponly=True, samesite="lax", secure=_cookie_secure(),
    )
    return response


async def _backfill_username(
    session: AsyncSession, user_id: int, username_hint: str, provider_uid: str
) -> None:
    """users.username이 아직 NULL일 때 provider 프로필 힌트로 채우기 위한 함수"""

    user = (
        await session.execute(select(User).where(User.id == user_id))
    ).scalar_one_or_none()
    # 이미 username이 있으면 덮어쓰지 않음
    if user is None or user.username:
        return
    base = username_hint.strip()[:40]
    if not base:
        return

    # username은 UNIQUE인데 프로필 이름은 겹칠 수 있음 → "힌트", "힌트-uid끝4자리" 순으로 시도, 둘 다 안 되면 포기
    for candidate in (base, f"{base}-{provider_uid[-4:]}"):
        if "@" in candidate:  # username '@' 금지 규칙
            continue
        # 다른 사용자가 이미 쓰는지 먼저 확인
        taken = (
            await session.execute(
                select(User.id).where(
                    User.username == candidate, User.id != user_id
                )
            )
        ).scalar_one_or_none()
        if taken is not None:
            continue

        # 확인과 저장 사이에 다른 txn이 같은 이름을 가져갈 수 있음
        # begin_nested(savepoint): txn 안의 부분 저장점, unique 위반 시 이 부분만 rollback → 로그인은 깨지지 않음
        # flush만 함, commit은 callback 끝에서
        try:
            async with session.begin_nested():
                user.username = candidate
                await session.flush()
            return
        except IntegrityError:
            continue


async def _backfill_verified_email(
    session: AsyncSession, user_id: int, verified_email: str
) -> None:
    """이메일 없이 가입했던 사용자가 나중에 이메일 제공에 동의했을 때 users.email을 채우기 위한 함수"""

    # FOR UPDATE: 같은 user row를 바꾸는 다른 txn이 있으면 그 commit까지 대기 → 최신 값으로 email 유무 확인
    user = (
        await session.execute(select(User).where(User.id == user_id).with_for_update())
    ).scalar_one_or_none()
    # 이미 email이 있으면 바꾸지 않음
    if user is None or user.email:
        return

    # 다른 사용자가 이미 쓰는 주소면 가져오지 않음
    taken = (
        await session.execute(
            select(User.id).where(
                User.email == verified_email,
                User.id != user_id,
            )
        )
    ).scalar_one_or_none()
    if taken is not None:
        return

    # 동시 요청의 unique 충돌은 savepoint로 흡수 (_backfill_username과 같은 방식)
    try:
        async with session.begin_nested():
            user.email = verified_email
            user.email_verified_at = func.now()
            await session.flush()
    except IntegrityError:
        return


# GET /auth/oauth/{provider}/callback — 2단계, provider가 브라우저를 이 주소로 redirect
@router.get("/{provider}/callback")
async def callback(
    provider: str,
    request: Request,
    state: str | None = None,
    code: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
    session: AsyncSession = Depends(get_session),
):
    """provider가 돌려보낸 사용자를 로그인 처리하고 one-time code를 붙여 host로 보내는 엔드포인트"""

    # 실제 provider는 code + state만 붙여 돌려보냄(redirect_uri 없음) → callback이 그걸 요구하면 안 됨
    # 거부·취소·invalid_scope 때는 code 없이 ?error=&error_description=&state=로 돌려보냄
    # → 422 스키마 에러가 아니라 깔끔한 4xx여야 함 (그래서 code/state가 Optional)
    # 1) provider 확인
    prov = get_provider(provider)
    if prov is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unsupported provider")

    # 2) provider가 에러를 줬거나 code가 없음 → provider 메시지로 400
    #    state 소비 없음, 토큰 발급 없음
    if error or not code or not state:
        detail = error_description or error or "missing code/state in provider callback"
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"provider error: {detail}")

    # 3) 설정된 host 성공 주소를 부수효과 전에 whitelist 확인
    #    whitelist 밖(설정 실수) → 400, state 소비 없음, 토큰 발급 없음
    success_url = _success_redirect()
    if not is_allowed_redirect(success_url):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "success redirect not allowed")
    # 성공 주소에 이미 query가 있으면 '&'로 이어 붙임
    sep = "&" if urlparse.urlparse(success_url).query else "?"

    # 4) state를 원자적으로 소비 (CSRF + PKCE verifier), 모름·사용됨·만료 → 400
    #    nonce 쿠키가 없으면 다른 브라우저에서 온 callback → 400 (로그인 CSRF 방지, authorize 참고)
    browser_nonce = request.cookies.get(BROWSER_COOKIE)
    if not browser_nonce:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired state")
    code_verifier = await _consume_state(session, _hash(state), provider, _hash(browser_nonce))
    if code_verifier is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired state")

    # 토큰 교환에 보내는 redirect_uri는 authorize 때와 반드시 같아야 함 (OAuth 규칙)
    # → query에서 받지 않고 같은 방식으로 다시 만듦
    provider_redirect_uri = _callback_uri(request, provider)

    # 5) provider HTTP 경계: code → 토큰 교환 → 프로필 조회
    #    에러·잘못된 payload(200 안의 에러 포함) → 깔끔한 400, 절대 500 아님
    try:
        token_set = await exchange_code(prov, code, code_verifier, provider_redirect_uri)
        access_token = token_set.get("access_token")
        if not access_token:
            raise ProviderError("provider token response missing access_token")
        profile = await fetch_userinfo(prov, access_token)
    except ProviderError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"provider error: {exc}")

    # 6) 신뢰할 수 있는 email 판정
    #    provider가 검증됐다고 할 때만 계정 연결에 쓸 수 있음
    #    미검증·없는 email로는 사용자를 찾거나 연결하지 않음
    #    → 아니면 위조된 provider email로 기존 계정을 가로챌 수 있음 (#26)
    provider_uid = profile["provider_uid"]
    raw_email = profile.get("email")
    verified_email = raw_email if (raw_email and profile.get("email_verified")) else None

    # 7) 사용자 결정 — 세 갈래
    auto_linked = False
    identity = (
        await session.execute(
            select(AuthIdentity).where(
                AuthIdentity.provider == provider,
                AuthIdentity.provider_uid == provider_uid,
            )
        )
    ).scalar_one_or_none()

    if identity is not None:
        # 7-a) 돌아온 SNS 사용자 — (provider, uid)만으로 식별, email과 무관
        user_id = identity.user_id
        if raw_email and not identity.email:
            # 새로 동의받은 provider 프로필 정보를 identity에도 남김
            identity.email = raw_email
        if verified_email is not None:
            await _backfill_verified_email(session, user_id, verified_email)
    elif verified_email is not None:
        # 7-b) 처음 보는 identity + 검증된 email
        #      INSERT ... ON CONFLICT (email) DO NOTHING RETURNING id
        #      - 새 email이면 사용자 생성 (인증된 상태로) → id 반환
        #      - 이미 있는 email이면 아무것도 안 하고 NULL 반환
        #      - "있는지 SELECT → 없으면 INSERT"로 하면 그 사이 동시 가입이 같은 주소를 차지할 수 있음
        #        → 한 문장으로 처리해 unique 충돌 예외 없이 분기
        user_id = await session.scalar(
            insert(User).values(email=verified_email, email_verified_at=func.now())
            .on_conflict_do_nothing(index_elements=[User.email])
            .returning(User.id)
        )
        if user_id is None:
            # 같은 email의 기존 계정 → row lock 잡고 인증 여부 확인
            existing = (await session.scalars(
                select(User).where(User.email == verified_email).with_for_update()
            )).one()
            if existing.email_verified_at is None:
                # 미인증 계정에는 합치지 않음 (v1.1.1 "인증된 계정만 합침")
                # → 남이 내 이메일로 만든 미인증 계정에 내 SNS 로그인이 붙는 것 방지
                # commit 없이 반환 → 이 txn의 변경 없음 (state 소비는 4)에서 이미 commit)
                return _callback_redirect(f"{success_url}{sep}error=account_exists_unverified")
            # 인증된 기존 계정 → 계정 합치기 (아래 8)에서 identity 추가)
            user_id = existing.id
            auto_linked = True
    else:
        # 7-c) id-only 가입 (#26): email 없음 또는 미검증 (예: 카카오 심사 전, Apple Hide-My-Email, 네이버)
        #      email NULL인 사용자 생성, (provider, uid)로만 식별
        #      email 기반 연결 없음 — 연결에 쓸 신뢰할 email이 없음
        user = User(email=None, username=None, password_hash=None)
        session.add(user)
        await session.flush()
        user_id = user.id

    # 8) 새 identity면 연결 row 추가
    if identity is None:
        # provider email은 미검증이어도 참고용으로 identity에 저장 (users 쪽은 NULL 유지)
        # provider가 email을 안 줬으면 NULL
        session.add(
            AuthIdentity(user_id=user_id, provider=provider, provider_uid=provider_uid, email=raw_email)
        )

    # 9) username 비어 있으면 프로필 힌트로 채우기
    username_hint = profile.get("username_hint") or profile.get("nickname")
    if isinstance(username_hint, str) and username_hint.strip():
        # 카카오는 nickname을 줌, 네이버는 @naver.com email의 local part 우선,
        # 선택 항목인 email에 동의 안 했으면 nickname/name
        await _backfill_username(session, user_id, username_hint, provider_uid)

    # 10) 짧은 수명의 one-time code만 발급 (여기서는 토큰도 쿠키도 없음) + commit
    #     host는 이 code를 들고 /auth/oauth/exchange를 호출 → exchange가 access token과 refresh 쿠키의
    #     유일한 발급처 → callback에서 refresh를 발급했다가 exchange가 대체해 버려지는 고아 refresh가 없음 (#28 P1)
    one_time = secrets.token_urlsafe(32)
    session.add(
        OAuthCode(
            code_hash=_hash(one_time),
            user_id=user_id,
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=_code_ttl()),
            used=False,
        )
    )
    # 7)~10)의 변경(사용자·identity·username·email·code)을 여기서 한 번에 commit
    await session.commit()
    if auto_linked:
        log_event("sns_auto_link", request, user_id)

    # 11) host 주소로 302 (?code=...) + nonce 쿠키 삭제
    location = f"{success_url}{sep}{urlparse.urlencode({'code': one_time})}"
    return _callback_redirect(location)


# exchange 요청 body: callback이 host 주소에 붙여 준 one-time code
class ExchangeIn(BaseModel):
    code: str


# one-time code 소비와 그 사용자 조회를 한 문장으로 (#17)
# - 예전 두 단계(소비 후 commit → 별도 SELECT user)는 pool을 쓰는 동시 부하에서 이긴 쪽의 SELECT가
#   일시적으로 0 row → NoResultFound → 500 → 사용자가 토큰 없이 남음
# - UPDATE ... RETURNING CTE와 users JOIN을 같은 문장에서 → 소비와 함께 사용자를 원자적으로 반환
#   → 이긴 쪽이 자기 사용자를 놓칠 수 없음
# - 결과: (user_id, email, email_verified_at) 1 row, 조건 불일치면 0 row
_CONSUME_CODE_AND_USER = text(
    """
    WITH consumed AS (
        UPDATE oauth_codes SET used = true
        WHERE code_hash = :code_hash AND used = false AND expires_at > now()
        RETURNING user_id
    )
    SELECT u.id AS user_id, u.email AS email, u.email_verified_at AS email_verified_at
    FROM users u JOIN consumed c ON u.id = c.user_id
    """
)


async def _consume_code_and_user(session: AsyncSession, code_hash: str):
    """one-time code를 소비하고 그 사용자의 (user_id, email, email_verified_at)을 돌려주는 함수, 쓸 수 없는 code면 None"""

    # 원래 시도 + deadlock·serialization 재시도 1회, 그래도 실패하면 예외 그대로 (500)
    for attempt in range(2):
        try:
            row = (await session.execute(_CONSUME_CODE_AND_USER, {"code_hash": code_hash})).first()
            await session.commit()
            return row  # (user_id, email, email_verified_at) 또는 None
        except DBAPIError as exc:
            await session.rollback()
            if attempt == 0 and _is_retryable(exc):
                continue
            raise


# POST /auth/oauth/exchange — 3단계, SPA의 /auth/callback 화면이 호출
# one-time code를 쓰는 이유: 토큰을 redirect URL에 넣으면 브라우저 기록·서버 로그·Referer로 샐 수 있음
@router.post("/exchange")
async def exchange(
    body: ExchangeIn,
    response: Response,
    session: AsyncSession = Depends(get_session),
):
    """callback이 준 one-time code를 access token과 refresh 쿠키로 바꾸는 엔드포인트"""
    row = await _consume_code_and_user(session, _hash(body.code))
    if row is None:
        # 정말로 무효·만료·사용됨 (또는 사용자 없는 code — 실제론 불가능) → 400
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired code")

    user_id, email, email_verified_at = row
    # issue_access는 이 세 값만 읽음 → DB에 붙지 않은 임시 User로 충분
    access = issue_access(User(id=user_id, email=email, email_verified_at=email_verified_at))
    # 새 chain으로 refresh 발급 (INSERT + commit)
    refresh = await issue_refresh(session, user_id)
    _set_refresh_cookie(response, refresh)
    return {"access_token": access}
