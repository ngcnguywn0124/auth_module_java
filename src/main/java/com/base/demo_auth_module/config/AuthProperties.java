package com.base.demo_auth_module.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

@Getter
@Setter
@ConfigurationProperties(prefix = "app.auth")
public class AuthProperties {

    private int maxFailedLoginAttempts = 5;

    private int accountLockDurationMinutes = 15;

    private String termsVersion = "v1.0";
}