package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import com.base.demo_auth_module.config.AuthProperties;
import com.base.demo_auth_module.modules.auth.notification.EmailService;
import com.base.demo_auth_module.modules.auth.security.AuthUserDetailsService;
import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.auth.service.AuthService;
import com.base.demo_auth_module.modules.auth.dto.response.AccountResponse;
import com.base.demo_auth_module.modules.auth.dto.response.AuthTokensResponse;
import com.base.demo_auth_module.modules.auth.service.LoginAttemptWorkflow;
import com.base.demo_auth_module.modules.auth.service.PasswordChangeWorkflow;
import com.base.demo_auth_module.modules.auth.service.PasswordRehashWorkflow;
import com.base.demo_auth_module.modules.auth.service.PasswordResetWorkflow;
import com.base.demo_auth_module.modules.auth.service.RateLimitService;
import com.base.demo_auth_module.modules.auth.service.RegistrationWorkflow;
import com.base.demo_auth_module.modules.auth.token.JwtService;
import com.base.demo_auth_module.modules.session.service.RefreshWorkflow;
import com.base.demo_auth_module.modules.session.service.SessionWorkflow;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Service;

import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.Locale;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthServiceImpl implements AuthService {
    private final RegistrationWorkflow registrationWorkflow;
    private final EmailService emailService;
    private final AuthenticationManager authenticationManager;
    private final AuthUserDetailsService userDetailsService;
    private final JwtService jwtService;
    private final SessionWorkflow sessionWorkflow;
    private final RefreshWorkflow refreshWorkflow;
    private final RateLimitService rateLimits;
    private final PasswordResetWorkflow passwordResetWorkflow;
    private final PasswordChangeWorkflow passwordChangeWorkflow;
    private final AuthProperties authProperties;
    private final LoginAttemptWorkflow loginAttempts;
    private final PasswordRehashWorkflow passwordRehashWorkflow;

    @Override
    public void register(String email, String password, String fullName, String clientIp) {
        requireAllowed("register-ip", clientIp, authProperties.getRegisterIpPerHour(), Duration.ofHours(1));
        requireAllowed("register-account", email.toLowerCase(Locale.ROOT),
                authProperties.getRegisterAccountPerHour(), Duration.ofHours(1));
        RegistrationWorkflow.PendingRegistration candidate;
        try {
            candidate = registrationWorkflow.createPending(email, password, fullName);
        } catch (DataIntegrityViolationException exception) {
            if (!isUniqueConflict(exception)) throw exception;
            candidate = null;
        }
        if (candidate != null) {
            RegistrationWorkflow.PendingRegistration pending = candidate;
            queueEmail(() -> emailService.sendVerification(pending.email(), pending.code()));
        }
    }

    @Override
    public void verifyEmail(String email, String code, String clientIp) {
        requireAllowed("verify-ip", clientIp, authProperties.getVerifyIpPer15Minutes(), Duration.ofMinutes(15));
        requireAllowed("verify-account", email.toLowerCase(Locale.ROOT),
                authProperties.getVerifyAccountPer15Minutes(), Duration.ofMinutes(15));
        if (!registrationWorkflow.verifyEmail(email, code)) {
            throw new AppException(ErrorCode.VERIFICATION_CODE_INVALID);
        }
    }

    @Override
    public void resendVerification(String email, String clientIp) {
        requireAllowed("verify-ip", clientIp, authProperties.getVerifyIpPer15Minutes(), Duration.ofMinutes(15));
        requireAllowed("verify-account", email.toLowerCase(Locale.ROOT),
                authProperties.getVerifyAccountPer15Minutes(), Duration.ofMinutes(15));
        RegistrationWorkflow.PendingRegistration pending = registrationWorkflow.resendVerification(email);
        if (pending != null) queueEmail(() -> emailService.sendVerification(pending.email(), pending.code()));
    }

    @Override
    public AuthTokensResponse login(String email, String password, String deviceType,
                             String userAgent, InetAddress remoteAddress) {
        String address = remoteAddress == null ? "unknown" : remoteAddress.getHostAddress();
        requireAllowed("login-ip", address, authProperties.getLoginIpPer15Minutes(), Duration.ofMinutes(15));
        requireAllowed("login-account", email.toLowerCase(Locale.ROOT),
                authProperties.getLoginAccountPer15Minutes(), Duration.ofMinutes(15));
        loginAttempts.unlockIfExpired(email);
        CustomUserPrincipal principal;
        try {
            var authentication = authenticationManager.authenticate(
                    UsernamePasswordAuthenticationToken.unauthenticated(email, password));
            principal = (CustomUserPrincipal) authentication.getPrincipal();
        } catch (BadCredentialsException exception) {
            loginAttempts.recordBadCredentials(email);
            throw new AppException(ErrorCode.INVALID_CREDENTIALS);
        } catch (AuthenticationException exception) {
            throw new AppException(ErrorCode.INVALID_CREDENTIALS);
        }
        loginAttempts.recordSuccess(email);
        passwordRehashWorkflow.rehashIfNeeded(principal.getId(), password);
        SessionWorkflow.SessionCredentials credentials = sessionWorkflow.create(principal.user(),
                deviceType, remoteAddress, userAgent);
        return new AuthTokensResponse(jwtService.createAccessToken(principal.user(), credentials.session().getId()),
                jwtService.getAccessTokenExpiresInSeconds(), credentials.rawRefreshToken(),
                credentials.session().getId(), account(principal));
    }

    @Override
    public AuthTokensResponse refresh(String rawRefreshToken) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new AppException(ErrorCode.REFRESH_TOKEN_INVALID);
        }
        RefreshWorkflow.Rotation rotation = refreshWorkflow.rotate(rawRefreshToken);
        if (!rotation.isSuccessful()) {
            if (rotation.rejection() == RefreshWorkflow.RejectReason.REUSE_DETECTED) {
                throw new AppException(ErrorCode.REFRESH_TOKEN_REVOKED,
                        "Refresh token reuse detected; session revoked");
            }
            throw new AppException(ErrorCode.REFRESH_TOKEN_INVALID);
        }
        CustomUserPrincipal principal = (CustomUserPrincipal) userDetailsService
                .loadUserById(rotation.session().getUser().getId());
        return new AuthTokensResponse(rotation.accessToken(), jwtService.getAccessTokenExpiresInSeconds(),
                rotation.rawRefreshToken(), rotation.session().getId(), account(principal));
    }

    @Override
    public void logout(String rawRefreshToken) {
        if (rawRefreshToken != null && !rawRefreshToken.isBlank()) {
            refreshWorkflow.revoke(rawRefreshToken, "LOGOUT");
        }
    }

    @Override
    public void requestPasswordReset(String email, String clientIp) {
        requireAllowed("password-reset-ip", clientIp, authProperties.getResetIpPerHour(), Duration.ofHours(1));
        requireAllowed("password-reset-account", email.toLowerCase(Locale.ROOT),
                authProperties.getResetAccountPerHour(), Duration.ofHours(1));
        PasswordResetWorkflow.ResetRequest reset = passwordResetWorkflow.request(email);
        if (reset != null) queueEmail(() -> emailService.sendPasswordReset(reset.email(), reset.code()));
    }

    @Override
    public void resetPassword(String email, String code, String newPassword, String clientIp) {
        requireAllowed("password-reset-confirm-ip", clientIp,
                authProperties.getResetConfirmIpPerHour(), Duration.ofHours(1));
        requireAllowed("password-reset-confirm-account", email.toLowerCase(Locale.ROOT),
                authProperties.getResetAccountPerHour(), Duration.ofHours(1));
        if (!passwordResetWorkflow.complete(email, code, newPassword)) {
            throw new AppException(ErrorCode.VERIFICATION_CODE_INVALID);
        }
    }

    @Override
    public void changePassword(CustomUserPrincipal principal, String currentPassword,
                               String newPassword, String clientIp) {
        requireAllowed("password-change-ip", clientIp,
                authProperties.getPasswordChangeIpPerHour(), Duration.ofHours(1));
        requireAllowed("password-change-account", principal.getId().toString(),
                authProperties.getPasswordChangeAccountPerHour(), Duration.ofHours(1));
        passwordChangeWorkflow.change(principal.getId(), principal.getSessionId(), currentPassword, newPassword);
    }

    @Override
    public AccountResponse account(CustomUserPrincipal principal) {
        List<String> roles = principal.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(authority -> authority.startsWith("ROLE_"))
                .sorted()
                .toList();
        List<String> permissions = principal.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(authority -> !authority.startsWith("ROLE_"))
                .sorted()
                .toList();
        return new AccountResponse(principal.getId(), principal.getUsername(), principal.getFullName(),
                roles, permissions);
    }

    private void requireAllowed(String bucket, String identity, int limit, Duration window) {
        if (!rateLimits.allow(bucket, identity, limit, window)) {
            throw new AppException(ErrorCode.RATE_LIMIT_EXCEEDED);
        }
    }

    private void queueEmail(Runnable action) {
        try {
            action.run();
        } catch (TaskRejectedException exception) {
            // Keep enumeration-resistant API responses, but make dropped mail visible to operators.
            log.error("Auth email queue is saturated; notification was not queued");
        }
    }

    private boolean isUniqueConflict(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof java.sql.SQLException sql && "23505".equals(sql.getSQLState())) return true;
        }
        return false;
    }
}
