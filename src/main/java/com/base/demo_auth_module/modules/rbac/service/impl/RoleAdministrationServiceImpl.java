package com.base.demo_auth_module.modules.rbac.service.impl;

import com.base.demo_auth_module.modules.rbac.service.RbacService;
import com.base.demo_auth_module.modules.rbac.service.RoleAdministrationService;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.rbac.repository.PermissionRepository;
import com.base.demo_auth_module.modules.rbac.repository.RoleRepository;
import com.base.demo_auth_module.modules.user.repository.UserRepository;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class RoleAdministrationServiceImpl implements RoleAdministrationService {
    private final RoleRepository roles;
    private final PermissionRepository permissions;
    private final UserRepository users;
    private final JdbcTemplate jdbc;
    private final AuditLogRepository auditLogs;

    @PreAuthorize("hasAuthority('role:create')")
    @Transactional
    public RbacService.RoleView create(CustomUserPrincipal actor, String code, String name,
                                      String description, List<String> permissionCodes) {
        List<String> codes = validatePermissions(actor, permissionCodes);
        if (roles.existsByCode(code)) throw new AppException(ErrorCode.ROLE_ALREADY_EXISTS);
        Role role = roles.saveAndFlush(new Role(code, name.trim(), description));
        replacePermissions(role.getId(), codes);
        audit(actor, "RBAC_ROLE_CREATED", role, codes);
        return new RbacService.RoleView(role.getId(), role.getCode(), role.getName(),
                role.getDescription(), false, codes);
    }

    @PreAuthorize("hasAuthority('role:update')")
    @Transactional
    public RbacService.RoleView update(CustomUserPrincipal actor, UUID roleId, String name,
                                      String description, List<String> permissionCodes) {
        Role role = roles.findByIdForUpdate(roleId)
                .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND));
        if (role.isSystem()) throw new AppException(ErrorCode.SYSTEM_ROLE_CANNOT_BE_DELETED);
        protectPrivilegedAssignments(actor, roleId);
        List<String> codes = validatePermissions(actor, permissionCodes);
        role.updateDetails(name.trim(), description);
        replacePermissions(roleId, codes);
        audit(actor, "RBAC_ROLE_UPDATED", role, codes);
        return new RbacService.RoleView(role.getId(), role.getCode(), role.getName(),
                role.getDescription(), false, codes);
    }

    @PreAuthorize("hasAuthority('role:delete')")
    @Transactional
    public void delete(CustomUserPrincipal actor, UUID roleId) {
        Role role = roles.findByIdForUpdate(roleId)
                .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND));
        if (role.isSystem()) throw new AppException(ErrorCode.SYSTEM_ROLE_CANNOT_BE_DELETED);
        Long assignments = jdbc.queryForObject("SELECT count(*) FROM user_roles WHERE role_id = ?", Long.class, roleId);
        if (assignments != null && assignments > 0) throw new AppException(ErrorCode.DATA_CONFLICT);
        audit(actor, "RBAC_ROLE_DELETED", role, List.of());
        roles.delete(role);
    }

    private List<String> validatePermissions(CustomUserPrincipal actor, List<String> requested) {
        List<String> codes = requested == null ? List.of() : requested.stream().distinct().sorted().toList();
        if (codes.size() > 100 || (!codes.isEmpty() && permissions.findByCodeIn(codes).size() != codes.size())) {
            throw new AppException(ErrorCode.VALIDATION_ERROR);
        }
        boolean superAdmin = actor.getAuthorities().stream()
                .anyMatch(authority -> "ROLE_SUPER_ADMIN".equals(authority.getAuthority()));
        Set<String> own = actor.getAuthorities().stream().map(org.springframework.security.core.GrantedAuthority::getAuthority)
                .collect(java.util.stream.Collectors.toSet());
        if (!superAdmin && !own.containsAll(codes)) throw new AppException(ErrorCode.HIERARCHY_VIOLATION);
        return codes;
    }

    private void replacePermissions(UUID roleId, List<String> codes) {
        jdbc.update("DELETE FROM role_permissions WHERE role_id = ?", roleId);
        if (!codes.isEmpty()) {
            jdbc.batchUpdate("INSERT INTO role_permissions (role_id, permission_id, assigned_at) "
                            + "SELECT ?, p.id, CURRENT_TIMESTAMP FROM permissions p WHERE p.code = ?",
                    codes, 100, (statement, code) -> {
                        statement.setObject(1, roleId);
                        statement.setString(2, code);
                    });
        }
    }

    private void protectPrivilegedAssignments(CustomUserPrincipal actor, UUID roleId) {
        boolean superAdmin = actor.getAuthorities().stream()
                .anyMatch(authority -> "ROLE_SUPER_ADMIN".equals(authority.getAuthority()));
        if (superAdmin) return;
        Long protectedAssignments = jdbc.queryForObject("""
                SELECT count(*) FROM user_roles ur
                JOIN roles assigned_role ON assigned_role.id = ur.role_id
                WHERE ur.role_id = ? AND assigned_role.code IN ('ROLE_ADMIN', 'ROLE_SUPER_ADMIN')
                """, Long.class, roleId);
        if (protectedAssignments != null && protectedAssignments > 0) {
            throw new AppException(ErrorCode.HIERARCHY_VIOLATION);
        }
    }

    private void audit(CustomUserPrincipal actor, String action, Role role, List<String> codes) {
        auditLogs.save(new AuditLog(users.getReferenceById(actor.getId()), actor.getUsername(), action,
                "ROLE", role.getId().toString(), "Custom role definition changed",
                Map.of("roleCode", role.getCode(), "permissionCodes", codes), Instant.now()));
    }
}
