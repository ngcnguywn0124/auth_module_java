package com.base.demo_auth_module.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

@Getter
@Setter
@ConfigurationProperties(prefix = "app.mail")
public class AppMailProperties {

    private boolean enabled = true;

    private String from;

    private String passwordResetUrl;
}
