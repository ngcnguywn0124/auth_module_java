package com.base.demo_auth_module.modules.auth.service;

import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;

import java.net.InetAddress;
import java.util.UUID;

/** Application contract for authentication use cases. */
public interface AuthService {
    void register(String email, String password, String fullName, String clientIp);

    void verifyEmail(String token, String clientIp);

    void resendVerification(String email, String clientIp);

    LoginResult login(String email, String password, String deviceType, String deviceName,
                      String userAgent, InetAddress remoteAddress);

    LoginResult refresh(String rawRefreshToken);

    void logout(String rawRefreshToken);

    void requestPasswordReset(String email, String clientIp);

    void resetPassword(String token, String newPassword, String clientIp);

    void changePassword(CustomUserPrincipal principal, String currentPassword,
                        String newPassword, String clientIp);

    AccountView account(CustomUserPrincipal principal);

    record LoginResult(String accessToken, long expiresIn, String refreshToken,
                       UUID sessionId, AccountView user) { }

    record AccountView(UUID id, String email, String fullName) { }
}
