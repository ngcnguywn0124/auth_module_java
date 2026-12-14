package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.modules.auth.service.LoginAttemptWorkflow;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.user.repository.UserRepository;

import com.base.demo_auth_module.config.AuthProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class LoginAttemptWorkflowImpl implements LoginAttemptWorkflow {
    private final UserRepository users;
    private final AuthProperties properties;
    private final AuditLogRepository auditLogs;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void unlockIfExpired(String email) {
        users.findByEmailForUpdate(email).ifPresent(user -> user.unlockIfExpired(Instant.now()));
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordBadCredentials(String email) {
        Instant now = Instant.now();
        auditLogs.save(new AuditLog(null, email, "AUTH_LOGIN_FAILED", "ACCOUNT", null,
                "Login failed", Map.of(), now));
        users.findByEmailForUpdate(email).ifPresent(user -> {
            if (!"ACTIVE".equals(user.getStatus())) return;
            boolean locked = user.recordFailedLogin(now, properties.getMaxFailedLoginAttempts(),
                    now.plus(properties.getAccountLockDurationMinutes(), ChronoUnit.MINUTES));
            if (locked) {
                auditLogs.save(new AuditLog(user, user.getEmail(), "AUTH_ACCOUNT_LOCKED", "USER",
                        user.getId().toString(), "Account locked after repeated invalid credentials",
                        Map.of("lockMinutes", properties.getAccountLockDurationMinutes()), now));
            }
        });
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordSuccess(String email) {
        users.findByEmailForUpdate(email).ifPresent(user -> user.clearFailedLoginAttempts(Instant.now()));
    }
}
