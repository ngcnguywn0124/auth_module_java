
package com.base.demo_auth_module.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "app.auth")
public class AuthProperties {

    @Positive
    private int maxFailedLoginAttempts = 5;

    @Positive
    private int accountLockDurationMinutes = 15;

    private boolean secureCookies = true;

    @NotNull
    @DurationMin(seconds = 60)
    private Duration sessionAbsoluteLifetime = Duration.ofDays(30);

    @NotNull
    @DurationMin(seconds = 60)
    private Duration sessionIdleTimeout = Duration.ofDays(7);

    @Positive private int registerIpPerHour = 10;
    @Positive private int registerAccountPerHour = 5;
    @Positive private int verifyIpPer15Minutes = 10;
    @Positive private int verifyAccountPer15Minutes = 5;
    @Positive private int loginIpPer15Minutes = 30;
    @Positive private int loginAccountPer15Minutes = 10;
    @Positive private int resetIpPerHour = 20;
    @Positive private int resetAccountPerHour = 5;
    @Positive private int resetConfirmIpPerHour = 20;
    @Positive private int passwordChangeIpPerHour = 10;
    @Positive private int passwordChangeAccountPerHour = 5;

    @NotBlank
    private String termsVersion = "v1.0";
}
