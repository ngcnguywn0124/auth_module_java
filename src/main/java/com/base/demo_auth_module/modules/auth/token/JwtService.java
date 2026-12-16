package com.base.demo_auth_module.modules.auth.token;

import com.base.demo_auth_module.modules.user.entity.User;

import java.util.List;
import java.util.Map;
import java.util.UUID;

public interface JwtService {
    String createAccessToken(User user, UUID sessionId);
    long getAccessTokenExpiresInSeconds();
    VerifiedAccessToken verifyAccessToken(String token);
    UUID getSubject(String token);
    UUID getSessionId(String token);
    boolean isValid(String token);
    List<Map<String, String>> jwks();

    record VerifiedAccessToken(UUID userId, UUID sessionId) { }
}
