"""필수 설정 4개를 환경 변수와 `.env`에서 읽는 앱 설정 파일 (F12)"""
import logging
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

logger = logging.getLogger(__name__)


def _split_csv(value: str) -> list[str]:
    """쉼표로 구분된 env 문자열을 리스트로 바꾸는 함수"""

    # 각 항목 앞뒤 공백 제거, 빈 항목은 버림 (예: "a, b,," → ["a", "b"])
    return [item.strip() for item in value.split(",") if item.strip()]

# BaseSettings: pydantic-settings 라이브러리의 클래스
# 1. 필드 이름과 같은 env 키를 찾음. 예를 들어 DATABASE_URL 필드는 env의 DATABASE_URL 값을 가져옴
# 2. 선언한 타입으로 바꾸고 검증(str, list[str] 등)
# 3. 필수 필드인데 키가 없으면 ValidationError를 발생시킴
# 기본값을 두지 않은 이유: 잘못된 설정으로 실행되는 것보다 시작하지 않는 쪽이 안전함
# 나머지 env(SMTP_HOST, JWT_*, OAUTH_* 등)는 각 모듈이 os.environ에서 직접 읽음
# TEST_DATABASE_URL은 테스트용 값이라 여기에 없음
class Settings(BaseSettings):
    """필수 설정 4개를 담는 설정 클래스"""

    # env_file=".env": 현재 작업 디렉터리의 .env도 읽음, 같은 키가 있으면 실제 환경 변수가 우선
    # extra="ignore": .env에 Settings에 없는 키(SMTP_HOST 등)가 있어도 에러 안 냄
    # hide_input_in_errors: 검증 에러에 입력값(DB 비밀번호 등)을 출력하지 않음
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

    # SQLAlchemy async 접속 주소 (postgresql+asyncpg://...)
    # compose에서는 컨테이너 네트워크 안 주소(postgres:5432)로 덮어씀
    DATABASE_URL: str

    # NoDecode: env 값을 가공 없이 문자열로 받음 → parse_csv가 쉼표 구분 형식을 처리
    #   NoDecode가 없으면 pydantic-settings가 list 타입 env를 JSON으로 파싱하려 함
    # ALLOWED_REDIRECT_URIS: SNS 로그인 성공 뒤 보낼 수 있는 주소 whitelist (open redirect 방지)
    #   운영에서는 실제 HTTPS 주소로 바꿔야 함
    ALLOWED_REDIRECT_URIS: Annotated[list[str], NoDecode]

    # CORS_ORIGINS: cross-origin 호출을 허용할 브라우저 출처(origin) 목록
    CORS_ORIGINS: Annotated[list[str], NoDecode]

    # 메일 서버와의 암호화 방식, 빠뜨리면 평문으로 보내지 않고 시작을 막음
    # starttls: 접속한 뒤 TLS로 전환 (Gmail 587), tls: 처음부터 TLS (465), none: 암호화 없음
    SMTP_TLS_MODE: Literal["starttls", "tls", "none"]

    # pydantic이 Settings 객체를 만들 때 자동으로 호출하는 검증 함수
    # return값은 pytdantic 타입 확인으로 넘어감
    @field_validator("ALLOWED_REDIRECT_URIS", "CORS_ORIGINS", mode="before")  # Pydantic에서 두 필드의 타입을 확인할 때, 아래 함수를 먼저 자동으로 실행함
    @classmethod  # 객체가 만들어지기 전에 호출되는 함수라서 self 대신 cls를 받음
    def parse_csv(cls, value):
        """쉼표 구분 문자열 env를 list[str]로 바꿔 주는 검증 함수"""
        if isinstance(value, str):  # 문자열이면
            return _split_csv(value)

        # 이미 리스트면(코드에서 직접 넣은 경우) 그대로 통과
        return value


# lru_cache: 첫 호출에서 env를 읽고 이후엔 같은 객체 반환 → env를 바꿔도 재시작 전까지 반영 안 됨
@lru_cache
def get_settings() -> Settings:
    """프로세스 전체가 Settings 하나를 공유하기 위해 캐시해서 돌려주는 함수"""
    settings = Settings()
    if settings.SMTP_TLS_MODE == "none":
        logger.warning("SMTP_TLS_MODE=none: mail is sent without encryption")
    return settings
