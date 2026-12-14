
package com.base.demo_auth_module.config;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "app.jwt")
public class JwtProperties {

    @NotBlank
    private String privateKeyPem;
    @NotBlank
    private String publicKeyPem;
    @NotBlank
    private String keyId;
    @NotBlank
    private String issuer;
    @NotBlank
    private String audience;

    // Optional previous verification key allows rotation overlap until old access
    // tokens expire. The previous private key is never needed by this service.
    private String previousKeyId;
    private String previousPublicKeyPem;

    @NotNull
    @DurationMin(nanos = 1)
    private Duration accessTokenExpiration = Duration.ofMinutes(10);

    @NotNull
    @DurationMin(nanos = 1)
    private Duration refreshTokenExpiration = Duration.ofDays(7);

    @NotNull
    @DurationMin(nanos = 1)
    private Duration rememberMeRefreshTokenExpiration = Duration.ofDays(30);
}
