package com.base.demo_auth_module.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

@Getter
@Setter
@ConfigurationProperties(prefix = "app.bootstrap.super-admin")
public class InitialSuperAdminProperties {
    private boolean enabled;
    private String email;
    private String password;
    private String fullName;
}
