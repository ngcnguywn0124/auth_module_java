package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.modules.auth.service.PasswordChangeWorkflow;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.session.service.SessionManagementService;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.modules.user.repository.UserRepository;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class PasswordChangeWorkflowImpl implements PasswordChangeWorkflow {
    private final AuthenticationManager authenticationManager;
    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final SessionManagementService sessions;
    private final AuditLogRepository auditLogs;

    @Transactional
    public void change(UUID userId, UUID currentSessionId, String currentPassword, String newPassword) {
        User user = users.findByIdForUpdate(userId).orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND));
        try {
            authenticationManager.authenticate(UsernamePasswordAuthenticationToken.unauthenticated(
                    user.getEmail(), currentPassword));
        } catch (AuthenticationException exception) {
            throw new AppException(ErrorCode.PASSWORD_NOT_MATCH);
        }
        if (passwords.matches(newPassword, user.getPasswordHash())) {
            throw new AppException(ErrorCode.NEW_PASSWORD_SAME_AS_OLD);
        }
        user.changePassword(passwords.encode(newPassword), Instant.now());
        if (currentSessionId == null) sessions.revokeAll(userId, "PASSWORD_CHANGED");
        else sessions.revokeAllExcept(userId, currentSessionId, "PASSWORD_CHANGED");
        auditLogs.save(new AuditLog(user, user.getEmail(), "AUTH_PASSWORD_CHANGED", "USER",
                user.getId().toString(), "Password changed after re-authentication",
                java.util.Map.of("currentSessionRetained", currentSessionId != null), Instant.now()));
    }
}
