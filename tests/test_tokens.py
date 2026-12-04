"""phase3.ckpt2 #20 — JWT access token, RS256, 공격 관점 검증 (F4, audit #3)"""
import time

import jwt
import pytest

from app.tokens import issue_access, verify_access, TokenError


class _User:
    """issue_access에 넘길 최소 사용자 객체 (.id·.email만 가짐)"""

    def __init__(self, id=1, email="a@b.com"):
        """테스트용 id·email을 저장하는 생성자"""
        self.id = id
        self.email = email


def test_access_is_rs256_and_carries_subject():
    token = issue_access(_User(id=7))
    header = jwt.get_unverified_header(token)
    assert header["alg"] == "RS256"
    claims = verify_access(token)
    assert str(claims["sub"]) == "7"


def test_access_ttl_clamped_at_900(monkeypatch):
    # env TTL이 더 커도 exp-iat은 절대 900을 넘으면 안 됨 (audit #3)
    monkeypatch.setenv("ACCESS_TTL", "100000")
    token = issue_access(_User())
    claims = verify_access(token)
    assert claims["exp"] - claims["iat"] <= 900


def test_access_ttl_uses_env_when_below_cap(monkeypatch):
    monkeypatch.setenv("ACCESS_TTL", "300")
    token = issue_access(_User())
    claims = verify_access(token)
    assert claims["exp"] - claims["iat"] == 300


def test_access_verify_rejects_tampered_token():
    token = issue_access(_User())
    # 토큰 끝(서명 부분) 세 글자를 바꿔 변조
    tampered = token[:-3] + ("aaa" if token[-3:] != "aaa" else "bbb")
    with pytest.raises(TokenError):
        verify_access(tampered)


def test_access_verify_rejects_expired_token(monkeypatch):
    monkeypatch.setenv("ACCESS_TTL", "1")
    token = issue_access(_User())
    time.sleep(2)
    with pytest.raises(TokenError):
        verify_access(token)


def test_access_verify_rejects_token_signed_with_wrong_key():
    # 상관없는 RSA 키로 서명한 토큰은 우리 공개키로 검증되면 안 됨
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization

    pk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = pk.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    forged = jwt.encode({"sub": "1"}, pem, algorithm="RS256")
    with pytest.raises(TokenError):
        verify_access(forged)
