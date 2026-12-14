package com.base.demo_auth_module.modules.auth.dto.response;

public record WebLoginResponse(String accessToken, long expiresIn, AccountResponse user,
                               String csrfToken) { }
