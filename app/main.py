"""보안 설정과 모든 라우터를 붙여 FastAPI 앱을 만드는 파일, uvicorn이 `app.main:app`으로 실행"""
import asyncio
import contextlib
from collections.abc import AsyncIterator

from fastapi import FastAPI

from app.cleanup import cleanup_loop
from app.routes.auth_email import router as auth_email_router
from app.routes.auth_find import router as auth_find_router
from app.routes.auth_local import router as auth_local_router
from app.routes.auth_reset import router as auth_reset_router
from app.routes.auth_token import router as auth_token_router
from app.routes.health import router as health_router
from app.routes.me import router as me_router
from app.routes.oauth import router as oauth_router
from app.routes.verify import router as verify_router
from app.security.middleware import apply_security, trusted_proxies


@contextlib.asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """앱이 떠 있는 동안 만료 row 삭제 작업을 돌리고, 끝날 때 멈추는 함수"""
    task = asyncio.create_task(cleanup_loop())
    yield
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


# FastAPI 앱 인스턴스, title은 /docs(OpenAPI) 제목
app = FastAPI(title="auth-service", lifespan=lifespan)

# 공통 보안(rate limit + CORS)을 라우터보다 먼저 설정
apply_security(app)
# 프록시 설정이 잘못됐으면 시작하지 않음
trusted_proxies()

# include_router: APIRouter에 모아 둔 경로들을 앱에 등록, 등록 순서는 경로가 겹치지 않아 동작에 무관
# local 인증 (가입·로그인·로그아웃 / 이메일 인증 / 토큰 갱신)
app.include_router(auth_local_router)
app.include_router(auth_email_router)
app.include_router(auth_token_router)
# 비밀번호 재설정 + 아이디 찾기
app.include_router(auth_reset_router)
app.include_router(auth_find_router)
# SNS OAuth (authorize / callback / exchange)
app.include_router(oauth_router)
# 사용자 정보 + host용 토큰 검증 창구
app.include_router(me_router)
app.include_router(verify_router)
# 헬스 체크
app.include_router(health_router)
