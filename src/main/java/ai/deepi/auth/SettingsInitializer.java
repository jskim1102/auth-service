package ai.deepi.auth;

import ai.deepi.auth.common.config.AuthSettings;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;

/** 검증을 마친 설정을 Bean으로 등록하고 경고를 기록 */
public class SettingsInitializer implements ApplicationContextInitializer<ConfigurableApplicationContext> {

    private final AuthSettings settings;

    public SettingsInitializer(AuthSettings settings) {
        this.settings = settings;
    }

    @Override
    public void initialize(ConfigurableApplicationContext context) {
        context.getBeanFactory().registerSingleton("authSettings", settings);
        settings.warnings().forEach(LoggerFactory.getLogger(AuthSettings.class)::warn);
    }
}
