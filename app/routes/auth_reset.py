"""Password reset routes (F7).

reset-request takes {identifier} = username OR email (login-style lookup). An
existing account WITH an email → mint a single-use, time-limited, sha256-hashed
token + send the raw token to that email + return 202 with a MASKED hint (local
first char + '*'×rest, full domain). An unknown identifier or an email-less SNS
id-only account → generic 202, NO hint. This is option-(a) (user-confirmed): a
minor account-enumeration tradeoff for UX, mitigated by the reset rate-limit
(F12) — it supersedes the earlier byte-identical-202 strict-enum standard.
reset (token → new argon2 password) is single-use: unused+unexpired → 204, else 400.
"""
import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.email import send_reset_email
from app.models import PasswordReset, RefreshToken, User
from app.refresh import _is_retryable  # canonical deadlock/serialization SQLSTATE check (#10)
from app.routes.auth_local import user_by_identifier
from app.security.middleware import limiter, reset_limit
from app.security.hashing import hash_password

router = APIRouter(prefix="/auth/password", tags=["auth"])

# Reset tokens are short-lived; env-overridable for ops, sane default otherwise.
DEFAULT_RESET_TTL = 60 * 30  # 30 minutes

# Generic 202 body when there's nothing to send to (unknown identifier, or an
# email-less SNS id-only account). Option-(a), user-confirmed: a minor enumeration
# tradeoff for UX, mitigated by the reset rate-limit. (#31 — supersedes the old
# byte-identical-202 standard.)
_GENERIC_ACCEPTED = {"message": "If an account matches, a reset email has been sent."}


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _mask_email(email: str) -> str:
    """Mask the local part (first char + '*' per remaining char), keep the full domain.

    sample@email.com → s*****@email.com ; a@e.com → a@e.com (1-char local).
    """
    local, _, domain = email.partition("@")
    if not local:
        return email
    masked_local = local[0] + "*" * (len(local) - 1)
    return f"{masked_local}@{domain}"


def _reset_ttl() -> int:
    return int(os.environ.get("RESET_TTL", DEFAULT_RESET_TTL))


class ResetRequestIn(BaseModel):
    # identifier = username OR email (same lookup as login) — people who log in by
    # username may not recall the signup email (#31).
    identifier: str


class ResetIn(BaseModel):
    token: str
    new_password: str = Field(min_length=8, max_length=128)


@router.post("/reset-request", status_code=status.HTTP_202_ACCEPTED)
@limiter.limit(reset_limit)  # brute-force / spam guard (F12); request param required by slowapi
async def reset_request(
    request: Request, body: ResetRequestIn, session: AsyncSession = Depends(get_session)
):
    user = await session.scalar(user_by_identifier(body.identifier))

    # Only a real account WITH an email gets a token + email + a masked hint. An
    # unknown identifier or an email-less SNS id-only account → generic 202, no hint
    # (option-a, user-confirmed). reset rate-limit mitigates the minor enum leak.
    if user is not None and user.email:
        raw_token = secrets.token_urlsafe(32)
        session.add(
            PasswordReset(
                token_hash=_hash(raw_token),
                user_id=user.id,
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=_reset_ttl()),
                used=False,
            )
        )
        await session.commit()
        await send_reset_email(user.email, raw_token)
        return {"message": f"A reset email has been sent to {_mask_email(user.email)}."}

    return _GENERIC_ACCEPTED


@router.post("/reset", status_code=status.HTTP_204_NO_CONTENT)
async def reset(body: ResetIn, session: AsyncSession = Depends(get_session)):
    consume = (
        update(PasswordReset)
        .where(
            PasswordReset.token_hash == _hash(body.token),
            PasswordReset.used.is_(False),
            PasswordReset.expires_at > func.now(),
        )
        .values(used=True)
        .returning(PasswordReset.user_id)
    )
    for attempt in range(2):
        try:
            async with session.begin():
                user_id = await session.scalar(consume)
                if user_id is None:
                    raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired reset token")
                await session.execute(
                    update(User).where(User.id == user_id)
                    .values(
                        password_hash=hash_password(body.new_password),
                        email_verified_at=func.coalesce(
                            User.email_verified_at, case((User.email.is_not(None), func.now()))
                        ),
                    )
                )
                active = (RefreshToken.user_id == user_id, RefreshToken.revoked.is_(False))
                while True:
                    await session.execute(update(RefreshToken).where(*active).values(revoked=True))
                    # A rotation that committed while UPDATE waited may have inserted a successor.
                    if await session.scalar(select(RefreshToken.id).where(*active).limit(1)) is None:
                        break
            return
        except DBAPIError as exc:
            if attempt or not _is_retryable(exc):
                raise

