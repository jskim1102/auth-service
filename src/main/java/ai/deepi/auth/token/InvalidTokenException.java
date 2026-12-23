package ai.deepi.auth.token;

/** 변조, 만료 등으로 access token을 인정할 수 없음 */
class InvalidTokenException extends RuntimeException {}
