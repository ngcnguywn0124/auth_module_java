
package com.base.demo_auth_module.config;

import jakarta.validation.constraints.Positive;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "app.verification")
public class VerificationProperties {

    @Positive
    private int otpExpirationMinutes = 5;

    @Positive
    private int maxAttempts = 5;
}
