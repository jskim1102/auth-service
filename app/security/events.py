"""사고 조사에 쓸 보안 이벤트를 stdout에 JSON 한 줄로 남기는 파일"""
import json
import logging
import sys
from datetime import datetime, timezone

from fastapi import Request
from slowapi.util import get_remote_address

# 전용 logger — 기본 설정에서는 INFO가 출력되지 않고, print는 버퍼에 남아 늦게 나오거나 사라짐
# StreamHandler는 한 줄마다 flush함
logger = logging.getLogger("auth.security")
logger.setLevel(logging.INFO)
logger.propagate = False
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(logging.Formatter("%(message)s"))
logger.addHandler(_handler)


def log_event(event: str, request: Request, user_id: int | None = None) -> None:
    """이벤트 이름, 시각(UTC), 클라이언트 IP, 사용자 번호를 기록하는 함수"""

    # 비밀번호·토큰·이메일·로그인 입력값은 넣지 않음
    # IP는 rate limit이 세는 값과 같음
    logger.info(json.dumps({
        "event": event,
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "ip": get_remote_address(request),
        "user_id": user_id,
    }))
