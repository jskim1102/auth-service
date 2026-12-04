"""비밀번호를 argon2로 해싱하고 확인하는 파일 (F2)"""
from passlib.context import CryptContext

# argon2: 일부러 느리고 메모리를 많이 쓰는 해시 → DB가 유출돼도 후보 비밀번호를 대량으로 대입하기 어려움
#   토큰은 긴 랜덤이라 sha256으로 충분하지만(app/refresh.py _hash), 비밀번호는 사람이 골라 추측 가능
# deprecated="auto": schemes 목록의 첫 방식 외에는 deprecated로 표시 (지금은 argon2 하나뿐)
_pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")


def hash_password(plaintext: str) -> str:
    """새 비밀번호를 저장용 argon2 해시 문자열로 바꾸는 함수"""

    # 호출마다 랜덤 salt가 붙음 → 같은 비밀번호라도 해시가 다름 (rainbow table 무력화)
    # 결과는 "$argon2"로 시작, 파라미터·salt가 함께 들어 있어 컬럼 하나에 저장 가능
    return _pwd_context.hash(plaintext)


def verify_password(plaintext: str, password_hash: str) -> bool:
    """입력 비밀번호가 저장된 argon2 해시와 맞는지 확인하는 함수, 맞으면 True"""

    # 상수 시간 비교 → 비교에 걸린 시간으로 정답을 추측하는 timing 공격 방지
    return _pwd_context.verify(plaintext, password_hash)
