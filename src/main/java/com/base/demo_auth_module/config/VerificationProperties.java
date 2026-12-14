
package com.base.demo_auth_module.config;

import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Max;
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
    @Max(60)
    private int otpExpirationMinutes = 5;

    @Positive
    @Max(10)
    private int maxAttempts = 5;

    @NotBlank
    @Size(min = 32)
    private String hmacKey;
}
