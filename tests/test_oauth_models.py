"""phase6 ← F8 — oauth_states + oauth_codes 모델 검증 (A안, 기존 테이블은 그대로 두고 추가만)"""
from app.db import Base
from app.models import OAuthCode, OAuthState


def _col(model, name):
    """모델의 컬럼 객체를 이름으로 꺼내는 함수"""
    return model.__table__.columns[name]


def test_oauth_tables_registered():
    tables = set(Base.metadata.tables)
    assert {"oauth_states", "oauth_codes"} <= tables


def test_oauth_state_fields():
    cols = OAuthState.__table__.columns
    assert {"state_hash", "code_verifier", "provider", "expires_at", "used"} <= set(cols.keys())
    assert _col(OAuthState, "state_hash").unique is True
    assert _col(OAuthState, "used").nullable is False


def test_oauth_code_fields_and_user_fk():
    cols = OAuthCode.__table__.columns
    assert {"code_hash", "user_id", "expires_at", "used"} <= set(cols.keys())
    assert _col(OAuthCode, "code_hash").unique is True
    assert _col(OAuthCode, "used").nullable is False
    fks = {fk.column.table.name for fk in _col(OAuthCode, "user_id").foreign_keys}
    assert "users" in fks
