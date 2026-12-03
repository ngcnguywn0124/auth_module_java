package com.base.demo_auth_module.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

@Getter
@Setter
@ConfigurationProperties(prefix = "app.verification")
public class VerificationProperties {

    private int otpExpirationMinutes = 5;

    private int maxAttempts = 5;
}
