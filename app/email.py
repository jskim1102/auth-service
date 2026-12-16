"""비밀번호 재설정·이메일 인증·아이디 찾기 메일을 SMTP로 보내는 파일 (F7)"""
import contextlib
import logging
import os
from collections.abc import Iterator
from email.message import EmailMessage

import aiosmtplib

from app.config import get_settings

logger = logging.getLogger(__name__)


@contextlib.contextmanager
def _log_failure(kind: str) -> Iterator[None]:
    """메일을 보내다 난 예외를 올리지 않고 로그만 남기는 블록"""

    # 세 메일 모두 BackgroundTasks로 응답 뒤에 실행됨 → 예외를 응답으로 알릴 수 없음, 사용자는 다시 요청하면 됨
    try:
        yield
    except Exception as exc:
        # SMTP 에러 메시지에 수신자나 메일 본문(토큰 포함)이 들어 있을 수 있음 → 예외 종류 이름만 기록
        logger.warning("%s email delivery failed (%s)", kind, type(exc).__name__)


async def send_reset_email(to_email: str, token: str) -> None:
    """비밀번호 재설정 링크를 사용자 메일로 보내는 함수, 실패해도 예외를 내지 않음"""
    with _log_failure("Password reset"):
        # EmailMessage()는 파이썬 표준 라이브러리(email.message)에 있는 메일 한 통을 담는 객체
        message = EmailMessage()
        message["From"] = os.environ["SMTP_FROM"]
        message["To"] = to_email
        message["Subject"] = "Password reset"
        # 클릭 가능한 링크 → SPA의 /reset 화면이 ?token=에서 토큰을 미리 채움 (#32)
        # APP_BASE_URL = 사용자가 앱에 접속하는 공개 주소, 직접 입력용으로 토큰 원문도 함께 넣음
        reset_url = f"{os.environ['APP_BASE_URL'].rstrip('/')}/reset?token={token}"
        message.set_content(
            "A password reset was requested for your account.\n\n"
            f"Reset your password: {reset_url}\n\n"
            f"(Or enter this token manually: {token})\n\n"
            "If you did not request this, you can ignore this email."
        )
        await _deliver(message)


async def _deliver(message: EmailMessage) -> None:
    """완성된 메일을 env에 설정된 SMTP 서버로 전송하는 함수"""

    # SMTP_HOST·SMTP_PORT는 필수, 없으면 KeyError
    # 암호화 방식은 SMTP_TLS_MODE로 정함 (config.Settings)
    #   starttls인데 서버가 지원하지 않으면 평문으로 보내지 않고 실패함
    tls_mode = get_settings().SMTP_TLS_MODE
    kwargs = {
        "hostname": os.environ["SMTP_HOST"],
        "port": int(os.environ["SMTP_PORT"]),
        "start_tls": tls_mode == "starttls",
        "use_tls": tls_mode == "tls",
    }

    # SMTP_USER가 있으면 로그인, 없으면 인증 없이 보냄(테스트만 가능)
    user = os.environ.get("SMTP_USER")
    password = os.environ.get("SMTP_PASSWORD")
    if user:
        kwargs["username"] = user
        kwargs["password"] = password
    await aiosmtplib.send(message, **kwargs)


async def send_verification_email(to_email: str, token: str) -> None:
    """이메일 인증 링크를 사용자 메일로 보내는 함수, 실패해도 예외를 내지 않음"""
    with _log_failure("Verification"):
        message = EmailMessage()
        message["From"] = os.environ["SMTP_FROM"]
        message["To"] = to_email
        message["Subject"] = "Verify your email address"
        url = f"{os.environ['APP_BASE_URL'].rstrip('/')}/verify-email?token={token}"
        message.set_content(f"Verify your email address using this link:\n\n{url}")
        await _deliver(message)


async def send_username_email(to_email: str, username: str) -> None:
    """아이디 찾기를 요청한 사용자에게 아이디(username)를 메일로 보내는 함수, 실패해도 예외를 내지 않음"""

    # 링크·토큰 없음: 등록된 메일로 받는 것 자체가 소유 확인 (재설정 메일과 같은 신뢰 모델)
    with _log_failure("Username"):
        message = EmailMessage()
        message["From"] = os.environ["SMTP_FROM"]
        message["To"] = to_email
        message["Subject"] = "Your username"
        message.set_content(
            "You requested to recover the username for your account.\n\n"
            f"Your username is: {username}\n\n"
            "Sign in with this username (or your email) and your password.\n"
            "If you did not request this, you can ignore this email."
        )
        await _deliver(message)
