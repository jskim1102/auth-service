"""Verify ownership of the email address registered on an account."""
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.email import send_verification_email
from app.models import EmailVerification, User
from app.refresh import _hash, _is_retryable
from app.routes.me import require_access_claims
from app.security.middleware import limiter, reset_limit

router = APIRouter(prefix="/auth/email/verify", tags=["auth"])
VERIFICATION_TTL = timedelta(hours=24)


def issue_verification(session: AsyncSession, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    session.add(EmailVerification(
        user_id=user_id,
        token_hash=_hash(token),
        expires_at=datetime.now(timezone.utc) + VERIFICATION_TTL,
    ))
    return token


class VerifyIn(BaseModel):
    token: str


class ResendIn(BaseModel):
    email: EmailStr


_VERIFY = text("""
    WITH consumed AS (
        UPDATE email_verifications SET used = true
        WHERE token_hash = :token_hash AND used = false AND expires_at > now()
          AND user_id = :user_id
        RETURNING user_id
    )
    UPDATE users SET email_verified_at = COALESCE(users.email_verified_at, now())
    FROM consumed WHERE users.id = consumed.user_id
    RETURNING users.id
""")


@router.post("", status_code=status.HTTP_204_NO_CONTENT)
async def verify_email(
    body: VerifyIn,
    claims: dict = Depends(require_access_claims),
    session: AsyncSession = Depends(get_session),
):
    params = {"token_hash": _hash(body.token), "user_id": int(claims["sub"])}
    for _ in range(2):
        try:
            user_id = await session.scalar(_VERIFY, params)
            await session.commit()
            if user_id is not None:
                return
            break
        except DBAPIError as exc:
            await session.rollback()
            if not _is_retryable(exc):
                raise
    raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired verification token")


@router.post("/resend", status_code=status.HTTP_202_ACCEPTED)
@limiter.limit(reset_limit)
async def resend_verification(
    request: Request,
    body: ResendIn,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
):
    user_id = await session.scalar(
        select(User.id)
        .where(User.email == body.email, User.email_verified_at.is_(None))
        .with_for_update()
    )
    if user_id is not None:
        token = issue_verification(session, user_id)
        await session.commit()
        background_tasks.add_task(send_verification_email, body.email, token)
    return {"message": "If this address needs verification, a verification email will be sent."}
