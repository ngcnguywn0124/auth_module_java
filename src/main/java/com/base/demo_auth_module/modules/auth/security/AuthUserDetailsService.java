package com.base.demo_auth_module.modules.auth.security;

import org.springframework.security.core.userdetails.UserDetailsService;

import java.util.UUID;

/** Spring Security user lookup contract with an identifier-based lookup for token refresh. */
public interface AuthUserDetailsService extends UserDetailsService {
    CustomUserPrincipal loadUserById(UUID userId);
}
