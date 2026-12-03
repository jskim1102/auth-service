"""서버가 살아 있는지 확인하는 헬스 체크 라우트 (F11)"""
from fastapi import APIRouter

# APIRouter: 관련 경로를 묶어 두는 단위, prefix가 모든 경로 앞에 붙고, app/main.py에서 include_router로 등록
# tags: /docs(OpenAPI)에서 묶어 보여 줄 그룹 이름
router = APIRouter(prefix="/auth", tags=["health"])


# GET /auth/health
# DB를 확인하지 않음 → DB가 죽어도 200 (liveness만 확인, readiness 아님)
@router.get("/health")
async def health():
    """프로세스가 떠 있는지 알려 주기 위한 헬스 체크 엔드포인트"""
    return {"status": "ok"}
