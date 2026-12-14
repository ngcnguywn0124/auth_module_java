package com.base.demo_auth_module.modules.auth.service;

import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.auth.dto.response.AccountResponse;
import com.base.demo_auth_module.modules.auth.dto.response.AuthTokensResponse;

import java.net.InetAddress;
import java.util.UUID;

/** Application contract for authentication use cases. */
public interface AuthService {
    void register(String email, String password, String fullName, String clientIp);

    void verifyEmail(String email, String code, String clientIp);

    void resendVerification(String email, String clientIp);

    AuthTokensResponse login(String email, String password, String deviceType,
                      String userAgent, InetAddress remoteAddress);

    AuthTokensResponse refresh(String rawRefreshToken);

    void logout(String rawRefreshToken);

    void requestPasswordReset(String email, String clientIp);

    void resetPassword(String email, String code, String newPassword, String clientIp);

    void changePassword(CustomUserPrincipal principal, String currentPassword,
                        String newPassword, String clientIp);

    AccountResponse account(CustomUserPrincipal principal);
}
