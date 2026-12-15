"""인증 테이블 7개의 SQLAlchemy ORM 모델 파일 (F1)"""
import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    String,
    UniqueConstraint,
    false,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


# 읽는 법: `이름: Mapped[파이썬 타입] = mapped_column(DB 옵션)` 한 줄 = DB 컬럼 하나
# - Mapped[X | None] 또는 nullable=True → NULL 허용, 그 외는 NOT NULL
class User(Base):
    """계정 하나 = users row 하나, local 가입과 SNS 가입이 같은 테이블을 씀"""

    __tablename__ = "users"

    # 사용자 번호(PK = 기본 키), INSERT 때 DB가 자동 증가로 채움
    # 다른 테이블의 user_id(FK)와 access token의 sub claim이 이 값을 가리킴
    id: Mapped[int] = mapped_column(primary_key=True)

    # 로그인·메일 발송에 쓰는 이메일 주소
    # - local 가입: 필수 입력(SignupIn), 처음엔 미인증 상태
    # - SNS 가입: provider가 검증한 이메일일 때만 채움
    # nullable: SNS id-only 사용자(예: 카카오 이메일 수집 심사 전, Apple Hide-My-Email)는 email 없이 생성
    # UNIQUE는 유지 — Postgres는 UNIQUE 컬럼에 NULL 여러 개를 허용 (#26)
    email: Mapped[str | None] = mapped_column(String, unique=True, nullable=True)

    # 이메일 소유가 확인된 시각, NULL = 미인증
    # 채워지는 경로: 인증 링크(auth_email), 비밀번호 재설정(auth_reset), provider가 검증한 이메일로 SNS 가입(oauth)
    #   + id-only 사용자가 검증된 이메일로 다시 SNS 로그인(oauth _backfill_verified_email)
    #   + migration 56cb8b7f20a4의 기존 구글·카카오 계정 일괄 backfill
    # SNS 계정 합치기 조건에 쓰임: 기존 계정이 인증돼 있어야 같은 이메일의 SNS 로그인을 합침
    # 로그인 조건인지는 email_verification_required가 정함
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # 이메일을 인증해야 로그인할 수 있는 계정인지, /auth/signup만 True로 저장
    # False: 이 컬럼이 생기기 전에 가입한 계정(미인증이어도 계속 로그인), SNS로 가입한 계정
    email_verification_required: Mapped[bool] = mapped_column(Boolean, server_default=false(), nullable=False)

    # 로그인 아이디, local 가입은 필수(3~64자), SNS는 provider 닉네임 힌트가 있으면 채움
    # SNS 전용 사용자는 password가 없고 username도 없을 수 있음 — 마찰 없는 가입을 위해 둘 다 nullable
    # username은 '@' 금지(가입 검증) → 로그인 identifier에 '@'가 있으면 email, 없으면 username으로 구분
    username: Mapped[str | None] = mapped_column(String, unique=True, nullable=True)

    # 비밀번호의 argon2 해시 ("$argon2..."로 시작), 비밀번호 원문은 저장 안 함
    # 로그인 때 입력한 비밀번호를 이 해시와 대조, NULL = 비밀번호 로그인 불가(SNS 전용)
    password_hash: Mapped[str | None] = mapped_column(String, nullable=True)

    # 계정 생성 시각
    # server_default=now(): INSERT 시 DB가 시각을 채움
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # 이 사용자에 연결된 로그인 수단 목록 (AuthIdentity.user와 양방향)
    # relationship: DB 컬럼이 아님, auth_identities.user_id(FK)로 SQLAlchemy가 찾아 주는 Python 속성
    identities: Mapped[list["AuthIdentity"]] = relationship(back_populates="user")


class AuthIdentity(Base):
    """사용자의 로그인 수단 하나 (local 또는 SNS provider 계정 하나)"""

    __tablename__ = "auth_identities"

    # 같은 provider의 같은 계정은 한 번만 연결 가능 → 하나의 SNS 계정이 두 user에 붙는 일 방지
    __table_args__ = (
        UniqueConstraint("provider", "provider_uid", name="uq_provider_uid"),
    )

    # 로그인 수단 row 번호(PK), DB가 자동 증가로 채움
    id: Mapped[int] = mapped_column(primary_key=True)

    # 이 로그인 수단의 주인 = users.id (FK), 한 사용자에 여러 row 가능 (1:N)
    # 계정 합치기 = 기존 user에 SNS identity row를 추가하는 것
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)

    # 어떤 로그인 수단인지, SNS 재로그인은 이메일이 아니라 (provider, provider_uid)로 사용자를 찾음
    provider: Mapped[str] = mapped_column(String, nullable=False)  # local|naver|kakao|google|github

    # provider 쪽 사용자 고유 id (구글 sub, 카카오 id, 네이버 response.id, 깃허브 id), local은 가입 email
    provider_uid: Mapped[str] = mapped_column(String, nullable=False)

    # provider가 준 email을 참고용으로 저장 (미검증이어도 저장), 계정 찾기·합치기에는 쓰지 않음
    email: Mapped[str | None] = mapped_column(String, nullable=True)

    # 이 로그인 수단의 주인 User 객체 (User.identities와 양방향)
    # relationship: DB 컬럼이 아님, user_id(FK)로 SQLAlchemy가 찾아 주는 Python 속성
    user: Mapped["User"] = relationship(back_populates="identities")


# 아래 5개 테이블은 모두 consume-once(한 번만 쓰는 토큰) 구조
# - 원문 대신 sha256 해시 저장 + 만료 시각 + 1회용 플래그(used·revoked)
# - 소비는 조건부 UPDATE ... RETURNING 한 문장 → 동시 요청 중 하나만 성공
class RefreshToken(Base):
    """발급한 refresh token 하나 (원문은 저장 안 함, 해시만)"""

    __tablename__ = "refresh_tokens"

    # refresh token row 번호(PK), DB가 자동 증가로 채움
    id: Mapped[int] = mapped_column(primary_key=True)

    # sha256(원문) hex, UNIQUE → 해시로 바로 조회
    # 원문은 발급 응답으로 클라이언트에게 한 번만 줌
    token_hash: Mapped[str] = mapped_column(String, unique=True, nullable=False)

    # 토큰 주인 = users.id (FK), 비밀번호 재설정 때 이 값으로 그 사용자의 토큰을 전부 revoke
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True, nullable=False)

    # chain_id: 한 번의 로그인에서 rotation으로 이어진 토큰들을 한 family로 묶는 id (option A)
    # 로그인하면 새 uuid4, rotation이면 이전 토큰의 chain_id를 이어받음
    # index: reuse detection 때 `WHERE chain_id = ?`로 chain 전체를 revoke하므로
    chain_id: Mapped[uuid.UUID] = mapped_column(index=True, nullable=False)

    # 만료 시각 = 발급 시각 + 14일, rotation으로 받은 새 토큰은 다시 14일 (단, 로그인 후 30일까지)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)

    # True = 사용 끝(rotation됨) 또는 revoke(로그아웃·reuse·비밀번호 재설정)
    # default=False는 Python 쪽 기본값 (DB server_default 아님)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # 발급 시각, server_default=now() → INSERT 시 DB가 채움
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class PasswordReset(Base):
    """비밀번호 재설정 토큰 하나 — 메일로 원문 발송, DB엔 해시만, 1회용·시간 제한"""

    __tablename__ = "password_resets"

    # 재설정 토큰 row 번호(PK), DB가 자동 증가로 채움
    id: Mapped[int] = mapped_column(primary_key=True)

    # sha256(토큰 원문) hex, UNIQUE, 원문은 재설정 메일로만 나감
    token_hash: Mapped[str] = mapped_column(String, unique=True, nullable=False)

    # 비밀번호를 바꿀 사용자 = users.id (FK)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)

    # 만료 시각 = 발급 + 기본 30분 (RESET_TTL env로 조정)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)

    # True = 이미 사용함 (1회용), reset이 조건부 UPDATE로 False → True
    # default=False는 Python 쪽 기본값 (DB server_default 아님)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class EmailVerification(Base):
    """이메일 인증 토큰 하나 — 인증 메일 링크로 원문 발송, DB엔 해시만, 1회용·24시간"""

    __tablename__ = "email_verifications"

    # 인증 토큰 row 번호(PK), DB가 자동 증가로 채움
    id: Mapped[int] = mapped_column(primary_key=True)

    # sha256(토큰 원문) hex, UNIQUE, 원문은 인증 메일 링크로만 나감
    token_hash: Mapped[str] = mapped_column(String, unique=True, nullable=False)

    # 인증할 사용자 = users.id (FK), 비밀번호나 access token으로 확인된 본인과 같아야 소비됨
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)

    # 만료 시각 = 발급 + 24시간 (auth_email.VERIFICATION_TTL 고정값, env로 조정 불가)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)

    # True = 이미 사용함 (1회용)
    # 다른 테이블과 달리 server_default=false → INSERT에서 used를 생략하면 DB가 false를 채움
    # (migration aa038b574ef1의 컬럼 정의와 일치)
    used: Mapped[bool] = mapped_column(Boolean, server_default=false(), nullable=False)


class OAuthState(Base):
    """authorize에서 만든 CSRF state + PKCE verifier, callback에서 한 번만 소비 (F8)"""

    __tablename__ = "oauth_states"

    # state row 번호(PK), DB가 자동 증가로 채움
    id: Mapped[int] = mapped_column(primary_key=True)

    # sha256(state 원문), 원문은 provider로 가는 authorize URL의 state 파라미터로만 나감
    state_hash: Mapped[str] = mapped_column(String, unique=True, nullable=False)

    # sha256(브라우저 nonce 쿠키 값), state를 시작한 브라우저에만 묶어 로그인 CSRF 방지
    # nullable: migration a7bd24c390e1에서 기존 row를 살리려고 nullable로 추가
    #   NULL row는 callback의 `browser_hash = ?` 조건에 절대 안 맞음 → 옛 state는 사용 불가
    browser_hash: Mapped[str | None] = mapped_column(String, nullable=True)

    # PKCE verifier 원문, provider 토큰 교환 때 원문이 필요해서 해시가 아니라 원문 저장
    code_verifier: Mapped[str] = mapped_column(String, nullable=False)  # PKCE verifier

    # 어느 provider로 시작했는지, 다른 provider의 callback에서 소비 불가
    provider: Mapped[str] = mapped_column(String, nullable=False)  # naver|kakao|google|github

    # 만료 시각 = 발급 + 기본 10분 (OAUTH_STATE_TTL)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)

    # True = callback에서 이미 소비함 (1회용)
    # default=False는 Python 쪽 기본값 (DB server_default 아님)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class OAuthCode(Base):
    """callback에서 만든 짧은 수명의 one-time code, exchange에서 한 번만 소비 (F8)"""

    __tablename__ = "oauth_codes"

    # code row 번호(PK), DB가 자동 증가로 채움
    id: Mapped[int] = mapped_column(primary_key=True)

    # sha256(one-time code 원문) hex, UNIQUE, 원문은 callback의 redirect URL에만 실림
    # URL에는 실제 토큰을 넣지 않음 → host가 POST /auth/oauth/exchange로 이 code를 토큰과 바꿈
    code_hash: Mapped[str] = mapped_column(String, unique=True, nullable=False)

    # callback에서 로그인이 확정된 사용자 = users.id (FK), exchange가 이 사용자로 토큰 발급
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)

    # 만료 시각 = 발급 + 기본 2분 (OAUTH_CODE_TTL)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)

    # True = exchange에서 이미 소비함 (1회용)
    # default=False는 Python 쪽 기본값 (DB server_default 아님)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
