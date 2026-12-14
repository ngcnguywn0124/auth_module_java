package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.modules.auth.service.PasswordResetWorkflow;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.auth.entity.UserVerification;
import com.base.demo_auth_module.modules.auth.repository.UserVerificationRepository;
import com.base.demo_auth_module.modules.auth.service.VerificationCodeService;
import com.base.demo_auth_module.config.VerificationProperties;
import com.base.demo_auth_module.modules.session.service.SessionManagementService;
import com.base.demo_auth_module.modules.session.service.SessionWorkflow;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.modules.user.repository.UserRepository;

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
    private final VerificationCodeService verificationCodes;
    private final VerificationProperties verificationProperties;

    public PasswordResetWorkflowImpl(UserRepository users, UserVerificationRepository verifications,
                                 PasswordEncoder passwords, SessionManagementService sessions,
                                 AuditLogRepository auditLogs, VerificationCodeService verificationCodes,
                                 VerificationProperties verificationProperties) {
        this.users = users;
        this.verifications = verifications;
        this.passwords = passwords;
        this.sessions = sessions;
        this.auditLogs = auditLogs;
        this.verificationCodes = verificationCodes;
        this.verificationProperties = verificationProperties;
    }

    @Transactional
    public ResetRequest request(String email) {
        User user = users.findByEmailForUpdate(email).orElse(null);
        if (user == null || !"ACTIVE".equals(user.getStatus()) || user.getEmailVerifiedAt() == null) return null;
        Instant now = Instant.now();
        verifications.invalidateOpen(user.getId(), "PASSWORD_RESET", now);
        String code = verificationCodes.generate();
        verifications.save(new UserVerification(user, "PASSWORD_RESET", "OTP", user.getEmail(),
                verificationCodes.digest(code), (short) verificationProperties.getMaxAttempts(), now,
                now.plus(verificationProperties.getOtpExpirationMinutes(), ChronoUnit.MINUTES)));
        return new ResetRequest(user.getEmail(), code);
    }

    @Transactional
    public boolean complete(String email, String code, String newPassword) {
        User user = users.findByEmailForUpdate(email).orElse(null);
        if (user == null || !"ACTIVE".equals(user.getStatus()) || user.getEmailVerifiedAt() == null) return false;
        UserVerification verification = verifications.findOpenForUpdate(user.getId(), "PASSWORD_RESET").orElse(null);
        if (verification == null) return false;
        Instant now = Instant.now();
        if (!verification.getExpiresAt().isAfter(now) || verification.getAttempts() >= verification.getMaxAttempts()) {
            return false;
        }
        if (!java.security.MessageDigest.isEqual(
                verification.getTokenHash().getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                verificationCodes.digest(code).getBytes(java.nio.charset.StandardCharsets.US_ASCII))) {
            verification.countAttempt();
            return false;
        }
        verification.consume(now);
        verifications.invalidateOpen(user.getId(), "PASSWORD_RESET", now);
        user.changePassword(passwords.encode(newPassword), now);
        sessions.revokeAll(user.getId(), "PASSWORD_RESET");
        auditLogs.save(new AuditLog(user, user.getEmail(), "AUTH_PASSWORD_RESET", "USER",
                user.getId().toString(), "Password reset completed; all sessions revoked",
                java.util.Map.of(), now));
        return true;
    }

}
