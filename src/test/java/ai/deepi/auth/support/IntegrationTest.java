package ai.deepi.auth.support;

import ai.deepi.auth.SettingsInitializer;
import ai.deepi.auth.common.config.AuthSettings;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.EnumerablePropertySource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ContextConfiguration;

/** 실제 포트와 PostgreSQL을 사용하는 통합 테스트. 환경변수는 @TestPropertySource의 env.이름으로 변경 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ContextConfiguration(initializers = IntegrationTest.TestSettings.class)
public abstract class IntegrationTest {

    @Autowired
    protected JdbcClient db;

    protected ApiClient api;

    @BeforeEach
    void connect(@LocalServerPort int port) {
        api = new ApiClient(port);
    }

    @BeforeEach
    void cleanTables() {
        db.sql("""
                TRUNCATE users, auth_identities, refresh_tokens, password_resets,
                         email_verifications, oauth_states, oauth_codes
                """).update();
    }

    static class TestSettings implements ApplicationContextInitializer<ConfigurableApplicationContext> {

        @Override
        public void initialize(ConfigurableApplicationContext context) {
            Map<String, String> env = TestEnvironment.variables(TestPostgres.createDatabase());
            env.putAll(overrides(context));
            new SettingsInitializer(AuthSettings.from(env)).initialize(context);
        }

        private static Map<String, String> overrides(ConfigurableApplicationContext context) {
            Map<String, String> overrides = new HashMap<>();
            context.getEnvironment().getPropertySources().forEach(source -> {
                if (source instanceof EnumerablePropertySource<?> properties) {
                    for (String name : properties.getPropertyNames()) {
                        if (name.startsWith("env.")) {
                            overrides.put(name.substring("env.".length()), String.valueOf(properties.getProperty(name)));
                        }
                    }
                }
            });
            return overrides;
        }
    }
}
