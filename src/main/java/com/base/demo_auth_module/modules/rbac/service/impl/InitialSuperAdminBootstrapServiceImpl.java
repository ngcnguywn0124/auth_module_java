package com.base.demo_auth_module.modules.rbac.service.impl;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.rbac.repository.RoleRepository;
import com.base.demo_auth_module.modules.rbac.service.InitialSuperAdminBootstrapService;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.modules.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Map;
import java.util.Locale;

@Service
@RequiredArgsConstructor
public class InitialSuperAdminBootstrapServiceImpl implements InitialSuperAdminBootstrapService {
    private static final String SUPER_ADMIN_CODE = "ROLE_SUPER_ADMIN";

    private final RoleRepository roles;
    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final JdbcTemplate jdbc;
    private final AuditLogRepository auditLogs;

    @Override
    @Transactional
    public Outcome bootstrap(String email, String password, String fullName) {
        Role role = roles.findByCodeForUpdate(SUPER_ADMIN_CODE)
                .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND,
                        "ROLE_SUPER_ADMIN must be seeded before bootstrap"));
        if (!role.isSystem()) {
            throw new AppException(ErrorCode.DATA_CONFLICT,
                    "ROLE_SUPER_ADMIN must be marked as a system role before bootstrap");
        }

        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        User existingUser = users.findByEmailForUpdate(normalizedEmail).orElse(null);
        boolean superAdminExists = Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (
                    SELECT 1 FROM user_roles ur
                    WHERE ur.role_id = ?
                )
                """, Boolean.class, role.getId()));

        if (superAdminExists) {
            if (existingUser != null && existingUser.getRoles().stream()
                    .anyMatch(existingRole -> SUPER_ADMIN_CODE.equals(existingRole.getCode()))) {
                return Outcome.ALREADY_BOOTSTRAPPED;
            }
            throw new AppException(ErrorCode.SUPER_ADMIN_ALREADY_EXISTS,
                    "A different Super Admin account is already assigned");
        }
        if (existingUser != null) {
            throw new AppException(ErrorCode.EMAIL_ALREADY_EXISTS,
                    "Bootstrap email already belongs to an existing account; use a dedicated new account");
        }

        Instant now = Instant.now();
        String encodedPassword = passwords.encode(password);
        User user = new User(normalizedEmail, encodedPassword, fullName.trim(), "PENDING_VERIFICATION");
        user.activate(now); // This account is provisioned by the trusted deployment operator.
        user.changePassword(encodedPassword, now);
        user.addRole(role);
        users.saveAndFlush(user);

        auditLogs.save(new AuditLog(null, "deployment-bootstrap", "RBAC_SUPER_ADMIN_BOOTSTRAPPED",
                "USER", user.getId().toString(), "Initial Super Admin account provisioned from deployment settings",
                Map.of("roleCode", SUPER_ADMIN_CODE, "method", "environment_bootstrap"), now));
        return Outcome.CREATED;
    }
}
