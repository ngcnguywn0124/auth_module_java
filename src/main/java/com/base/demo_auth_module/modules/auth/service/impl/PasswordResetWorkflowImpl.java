package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.modules.auth.service.PasswordResetWorkflow;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.auth.entity.UserVerification;
import com.base.demo_auth_module.modules.auth.repository.UserVerificationRepository;
import com.base.demo_auth_module.modules.session.service.SessionManagementService;
import com.base.demo_auth_module.modules.session.service.SessionWorkflow;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.common.util.TokenSecrets;
import com.base.demo_auth_module.modules.user.repository.UserRepository;
import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Service
public class PasswordResetWorkflowImpl implements PasswordResetWorkflow {
    private final UserRepository users;
    private final UserVerificationRepository verifications;
    private final PasswordEncoder passwords;
    private final SessionManagementService sessions;
    private final AuditLogRepository auditLogs;

    public PasswordResetWorkflowImpl(UserRepository users, UserVerificationRepository verifications,
                                 PasswordEncoder passwords, SessionManagementService sessions,
                                 AuditLogRepository auditLogs) {
        this.users = users;
        this.verifications = verifications;
        this.passwords = passwords;
        this.sessions = sessions;
        this.auditLogs = auditLogs;
    }

    @Transactional
    public ResetRequest request(String email) {
        User user = users.findByEmailForUpdate(email).orElse(null);
        if (user == null || !"ACTIVE".equals(user.getStatus()) || user.getEmailVerifiedAt() == null) return null;
        Instant now = Instant.now();
        verifications.invalidateOpen(user.getId(), "PASSWORD_RESET", now);
        String raw = TokenSecrets.generate();
        verifications.save(new UserVerification(user, "PASSWORD_RESET", "LINK", user.getEmail(),
                TokenSecrets.sha256(raw), (short) 5, now, now.plus(30, ChronoUnit.MINUTES)));
        return new ResetRequest(user.getEmail(), raw);
    }

    @Transactional
    public void complete(String rawToken, String newPassword) {
        String digest = TokenSecrets.sha256(rawToken);
        UserVerification candidate = verifications.findByHash(digest, "PASSWORD_RESET")
                .orElseThrow(PasswordResetWorkflowImpl::invalidToken);
        User user = users.findByIdForUpdate(candidate.getUser().getId())
                .orElseThrow(PasswordResetWorkflowImpl::invalidToken);
        UserVerification verification = verifications.findForUpdate(digest, "PASSWORD_RESET")
                .orElseThrow(PasswordResetWorkflowImpl::invalidToken);
        Instant now = Instant.now();
        if (verification.getUsedAt() != null || verification.getRevokedAt() != null || !verification.getExpiresAt().isAfter(now)
                || verification.getAttempts() >= verification.getMaxAttempts()) {
            throw invalidToken();
        }
        verification.consume(now);
        verifications.invalidateOpen(user.getId(), "PASSWORD_RESET", now);
        user.changePassword(passwords.encode(newPassword), now);
        sessions.revokeAll(user.getId(), "PASSWORD_RESET");
        auditLogs.save(new AuditLog(user, user.getEmail(), "AUTH_PASSWORD_RESET", "USER",
                user.getId().toString(), "Password reset completed; all sessions revoked",
                java.util.Map.of(), now));
    }

    private static AppException invalidToken() {
        return new AppException(ErrorCode.VERIFICATION_CODE_INVALID);
    }

}
