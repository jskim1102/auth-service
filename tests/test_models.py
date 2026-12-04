"""phase3.ckpt1 #18 — 처음 만든 SQLAlchemy 모델 4개와 제약 조건 검증 (F1)"""
from app.db import Base
from app.models import AuthIdentity, PasswordReset, RefreshToken, User


def _col(model, name):
    """모델 테이블에서 이름으로 컬럼 정의를 꺼내기 위한 함수"""
    return model.__table__.columns[name]


def test_all_four_tables_registered():
    tables = set(Base.metadata.tables)
    assert {"users", "auth_identities", "refresh_tokens", "password_resets"} <= tables


def test_user_nullability_and_unique():
    # SNS 전용 / id-only 가입: username, password_hash, email 모두 NULL 허용
    # (#26 — 이메일 심사 전 카카오 / Apple Hide-My-Email은 email이 없음)
    assert _col(User, "username").nullable is True
    assert _col(User, "password_hash").nullable is True
    assert _col(User, "email").nullable is True
    assert _col(User, "email").unique is True  # UNIQUE 유지 (Postgres는 NULL 여러 개 허용)
    assert _col(User, "username").unique is True


def test_auth_identity_composite_unique():
    uniques = [
        tuple(c.name for c in con.columns)
        for con in AuthIdentity.__table__.constraints
        if con.__class__.__name__ == "UniqueConstraint"
    ]
    assert ("provider", "provider_uid") in uniques


def test_auth_identity_user_fk():
    fks = {fk.column.table.name for fk in _col(AuthIdentity, "user_id").foreign_keys}
    assert "users" in fks


def test_refresh_token_has_chain_id_and_hash_fields():
    # chain_id (option A): reuse detection용으로 rotation 묶음을 이어 줌
    cols = RefreshToken.__table__.columns
    assert "chain_id" in cols
    assert "token_hash" in cols
    assert "expires_at" in cols
    assert _col(RefreshToken, "revoked").nullable is False
    fks = {fk.column.table.name for fk in _col(RefreshToken, "user_id").foreign_keys}
    assert "users" in fks


def test_password_reset_fields():
    cols = PasswordReset.__table__.columns
    assert {"token_hash", "user_id", "expires_at", "used"} <= set(cols.keys())
    fks = {fk.column.table.name for fk in _col(PasswordReset, "user_id").foreign_keys}
    assert "users" in fks
