package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.modules.auth.service.RegistrationWorkflow;
import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;

import com.base.demo_auth_module.modules.auth.entity.UserVerification;
import com.base.demo_auth_module.modules.auth.repository.UserVerificationRepository;
import com.base.demo_auth_module.modules.auth.service.VerificationCodeService;
import com.base.demo_auth_module.config.VerificationProperties;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.rbac.repository.RoleRepository;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.modules.user.repository.UserRepository;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Service
public class RegistrationWorkflowImpl implements RegistrationWorkflow {
    private final UserRepository users;
    private final RoleRepository roles;
    private final UserVerificationRepository verifications;
    private final PasswordEncoder passwordEncoder;
    private final AuditLogRepository auditLogs;
    private final VerificationCodeService verificationCodes;
    private final VerificationProperties verificationProperties;

    public RegistrationWorkflowImpl(UserRepository users, RoleRepository roles,
                                UserVerificationRepository verifications,
                                PasswordEncoder passwordEncoder,
                                AuditLogRepository auditLogs,
                                VerificationCodeService verificationCodes,
                                VerificationProperties verificationProperties) {
        this.users = users;
        this.roles = roles;
        this.verifications = verifications;
        this.passwordEncoder = passwordEncoder;
        this.auditLogs = auditLogs;
        this.verificationCodes = verificationCodes;
        this.verificationProperties = verificationProperties;
    }

    @Transactional
    public PendingRegistration createPending(String email, String password, String fullName) {
        String encodedPassword = passwordEncoder.encode(password);
        if (users.existsByEmailIgnoreCaseAndDeletedAtIsNull(email)) return null;
        Role defaultRole = roles.findByCode("ROLE_USER")
                .orElseThrow(() -> new IllegalStateException("ROLE_USER must be seeded by Flyway"));
        User user = new User(email.trim(), encodedPassword, fullName.trim(), "PENDING_VERIFICATION");
        user.addRole(defaultRole);
        users.save(user);

        String code = verificationCodes.generate();
        Instant now = Instant.now();
        verifications.save(new UserVerification(user, "EMAIL_VERIFY", "OTP", user.getEmail(),
                verificationCodes.digest(code), (short) verificationProperties.getMaxAttempts(), now,
                now.plus(verificationProperties.getOtpExpirationMinutes(), ChronoUnit.MINUTES)));
        return new PendingRegistration(email.trim(), code);
    }

    @Transactional
    public boolean verifyEmail(String email, String code) {
        User user = users.findByEmailForUpdate(email).orElse(null);
        if (user == null || !"PENDING_VERIFICATION".equals(user.getStatus())) return false;
        UserVerification verification = verifications.findOpenForUpdate(user.getId(), "EMAIL_VERIFY").orElse(null);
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
        user.activate(now);
        auditLogs.save(new AuditLog(user, user.getEmail(), "AUTH_EMAIL_VERIFIED", "USER",
                user.getId().toString(), "Email address verified", java.util.Map.of(), now));
        return true;
    }

    @Transactional
    public PendingRegistration resendVerification(String email) {
        User user = users.findByEmailForUpdate(email).orElse(null);
        if (user == null || !"PENDING_VERIFICATION".equals(user.getStatus())) return null;
        Instant now = Instant.now();
        verifications.invalidateOpen(user.getId(), "EMAIL_VERIFY", now);
        String code = verificationCodes.generate();
        verifications.save(new UserVerification(user, "EMAIL_VERIFY", "OTP", user.getEmail(),
                verificationCodes.digest(code), (short) verificationProperties.getMaxAttempts(), now,
                now.plus(verificationProperties.getOtpExpirationMinutes(), ChronoUnit.MINUTES)));
        return new PendingRegistration(user.getEmail(), code);
    }

}
