package com.base.demo_auth_module.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

import static org.assertj.core.api.Assertions.assertThat;

class JwtPropertiesValidationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(TestConfig.class)
            .withPropertyValues(
                    "app.jwt.private-key-pem=test-private-key",
                    "app.jwt.public-key-pem=test-public-key",
                    "app.jwt.key-id=auth-key-1",
                    "app.jwt.issuer=http://localhost:8080",
                    "app.jwt.audience=demo-auth-api"
            );

    @Test
    void bindsValidDurationProperties() {
        contextRunner
                .withPropertyValues(
                        "app.jwt.access-token-expiration=10m",
                        "app.jwt.refresh-token-expiration=7d",
                        "app.jwt.remember-me-refresh-token-expiration=30d"
                )
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    JwtProperties props = context.getBean(JwtProperties.class);
                    assertThat(props.getAccessTokenExpiration()).hasMinutes(10);
                    assertThat(props.getRefreshTokenExpiration()).hasDays(7);
                    assertThat(props.getRememberMeRefreshTokenExpiration()).hasDays(30);
                });
    }

    @Test
    void rejectsZeroOrNegativeDurations() {
        contextRunner
                .withPropertyValues("app.jwt.access-token-expiration=0s")
                .run(context -> assertThat(context).hasFailed());

        contextRunner
                .withPropertyValues("app.jwt.refresh-token-expiration=-5s")
                .run(context -> assertThat(context).hasFailed());
    }

    @Configuration
    @EnableConfigurationProperties(JwtProperties.class)
    static class TestConfig {
    }
}
