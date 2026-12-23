package ai.deepi.auth.support;

import static org.assertj.core.api.Assertions.assertThat;

import ai.deepi.auth.SettingsInitializer;
import ai.deepi.auth.common.config.AuthSettings;
import com.zaxxer.hikari.HikariDataSource;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.locks.LockSupport;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.util.TestPropertyValues;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.EnumerablePropertySource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.transaction.support.TransactionTemplate;

/** 실제 포트와 PostgreSQL을 사용하는 통합 테스트. 환경변수는 @TestPropertySource의 env.이름으로 변경 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ContextConfiguration(initializers = IntegrationTest.TestSettings.class)
public abstract class IntegrationTest {

    @Autowired
    protected HikariDataSource dataSource;

    @Autowired
    protected JdbcClient db;

    @Autowired
    protected TransactionTemplate transaction;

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

    protected int createUser(String email) {
        return db.sql("INSERT INTO users (email) VALUES (?) RETURNING id").param(email).query(Integer.class).single();
    }

    @BeforeEach
    void resetServices() throws Exception {
        TestServices.BREACHED_PASSWORDS.reply(request -> StubServer.Reply.of(200, ""));
        TestServices.MAIL.purgeEmailFromAllMailboxes();
    }

    /** 현재 트랜잭션의 락을 다른 연결이 기다릴 때까지 대기 */
    protected void awaitBlockedConnection() {
        Instant deadline = Instant.now().plusSeconds(5);
        while (!db.sql("""
                SELECT EXISTS (SELECT 1 FROM pg_locks
                               WHERE NOT granted AND pg_backend_pid() = ANY (pg_blocking_pids(pid)))
                """).query(Boolean.class).single()) {
            assertThat(Instant.now()).as("락을 기다리는 연결이 없음").isBefore(deadline);
            LockSupport.parkNanos(10_000_000);
        }
    }

    static class TestSettings implements ApplicationContextInitializer<ConfigurableApplicationContext> {

        @Override
        public void initialize(ConfigurableApplicationContext context) {
            Map<String, String> env = TestEnvironment.variables(TestPostgres.databaseUrl(TestPostgres.createDatabase()));
            env.putAll(overrides(context));
            new SettingsInitializer(AuthSettings.from(env)).initialize(context);
            TestPropertyValues.of("auth.breached-password-url=" + TestServices.BREACHED_PASSWORDS.url() + "/range/")
                    .applyTo(context);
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
