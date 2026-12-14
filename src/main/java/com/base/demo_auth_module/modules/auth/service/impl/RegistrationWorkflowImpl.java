package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.modules.auth.service.RegistrationWorkflow;
import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;

import com.base.demo_auth_module.modules.auth.entity.UserVerification;
import com.base.demo_auth_module.modules.auth.repository.UserVerificationRepository;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.rbac.repository.RoleRepository;
import com.base.demo_auth_module.modules.session.service.SessionWorkflow;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.common.util.TokenSecrets;
import com.base.demo_auth_module.modules.user.repository.UserRepository;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;

@Service
public class RegistrationWorkflowImpl implements RegistrationWorkflow {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final UserRepository users;
    private final RoleRepository roles;
    private final UserVerificationRepository verifications;
    private final PasswordEncoder passwordEncoder;
    private final AuditLogRepository auditLogs;

    public RegistrationWorkflowImpl(UserRepository users, RoleRepository roles,
                                UserVerificationRepository verifications,
                                PasswordEncoder passwordEncoder,
                                AuditLogRepository auditLogs) {
        this.users = users;
        this.roles = roles;
        this.verifications = verifications;
        this.passwordEncoder = passwordEncoder;
        this.auditLogs = auditLogs;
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

        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        String digest = sha256(rawToken);
        Instant now = Instant.now();
        verifications.save(new UserVerification(user, "EMAIL_VERIFY", "LINK", user.getEmail(), digest,
                (short) 5, now, now.plus(15, ChronoUnit.MINUTES)));
        return new PendingRegistration(email.trim(), rawToken);
    }

    @Transactional
    public void verifyEmail(String rawToken) {
        String digest = sha256(rawToken);
        UserVerification candidate = verifications.findByHash(digest, "EMAIL_VERIFY")
                .orElseThrow(() -> new AppException(ErrorCode.VERIFICATION_CODE_INVALID));
        users.findByIdForUpdate(candidate.getUser().getId())
                .orElseThrow(() -> new AppException(ErrorCode.VERIFICATION_CODE_INVALID));
        UserVerification verification = verifications.findForUpdate(digest, "EMAIL_VERIFY")
                .orElseThrow(() -> new AppException(ErrorCode.VERIFICATION_CODE_INVALID));
        Instant now = Instant.now();
        if (verification.getUsedAt() != null || verification.getRevokedAt() != null || !verification.getExpiresAt().isAfter(now)
                || verification.getAttempts() >= verification.getMaxAttempts()) {
            throw new AppException(ErrorCode.VERIFICATION_CODE_INVALID);
        }
        verification.consume(now);
        verification.getUser().activate(now);
        User user = verification.getUser();
        auditLogs.save(new AuditLog(user, user.getEmail(), "AUTH_EMAIL_VERIFIED", "USER",
                user.getId().toString(), "Email address verified", java.util.Map.of(), now));
    }

    @Transactional
    public PendingRegistration resendVerification(String email) {
        User user = users.findByEmailForUpdate(email).orElse(null);
        if (user == null || !"PENDING_VERIFICATION".equals(user.getStatus())) return null;
        Instant now = Instant.now();
        verifications.invalidateOpen(user.getId(), "EMAIL_VERIFY", now);
        String rawToken = TokenSecrets.generate();
        verifications.save(new UserVerification(user, "EMAIL_VERIFY", "LINK", user.getEmail(),
                TokenSecrets.sha256(rawToken), (short) 5, now, now.plus(15, ChronoUnit.MINUTES)));
        return new PendingRegistration(user.getEmail(), rawToken);
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

}
