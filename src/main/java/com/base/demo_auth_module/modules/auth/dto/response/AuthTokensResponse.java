package com.base.demo_auth_module.modules.auth.dto.response;

import java.util.UUID;

/** Mobile credential response. Web responses intentionally use WebLoginResponse without a refresh token. */
public record AuthTokensResponse(String accessToken, long expiresIn, String refreshToken,
                                 UUID sessionId, AccountResponse user) { }
