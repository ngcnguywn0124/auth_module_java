
package com.base.demo_auth_module.config;

import jakarta.validation.constraints.Email;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "app.mail")
public class AppMailProperties {

    private boolean enabled;

    @Email
    private String from;

    private String passwordResetUrl;

    private String verificationUrl;
}
