package ai.deepi.auth.support;

import java.util.HashMap;
import java.util.Map;

/** 테스트 서버에 전달하는 환경변수의 기본값 */
public final class TestEnvironment {

    private TestEnvironment() {}

    public static Map<String, String> variables(String database) {
        return new HashMap<>(Map.of(
                "DATABASE_URL", TestPostgres.databaseUrl(database),
                "ALLOWED_REDIRECT_URIS", "http://localhost:5176/auth/callback",
                "CORS_ORIGINS", "http://localhost:5176",
                "SMTP_TLS_MODE", "none",
                "JWT_PRIVATE_KEY_PATH", TestKeys.PRIVATE_KEY.toString(),
                "JWT_PUBLIC_KEY_PATH", TestKeys.PUBLIC_KEY.toString()));
    }
}
