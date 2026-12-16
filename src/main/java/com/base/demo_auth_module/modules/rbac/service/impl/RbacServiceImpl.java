package com.base.demo_auth_module.modules.rbac.service.impl;

import com.base.demo_auth_module.modules.rbac.service.RbacService;
import com.base.demo_auth_module.modules.rbac.dto.response.PermissionResponse;
import com.base.demo_auth_module.modules.rbac.dto.response.RoleResponse;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.rbac.entity.Permission;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.rbac.repository.PermissionRepository;
import com.base.demo_auth_module.modules.rbac.repository.RoleRepository;
import com.base.demo_auth_module.modules.user.entity.User;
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
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class RbacServiceImpl implements RbacService {
    private final RoleRepository roles;
    private final PermissionRepository permissions;
    private final UserRepository users;
    private final JdbcTemplate jdbc;
    private final AuditLogRepository auditLogs;

    @PreAuthorize("hasAuthority('role:read')")
    @Transactional(readOnly = true)
    public List<RoleResponse> roles() {
        return roles.findAllWithPermissions().stream().map(RoleResponse::from).toList();
    }

    @PreAuthorize("hasAuthority('role:read')")
    @Transactional(readOnly = true)
    public RoleResponse role(UUID roleId) {
        return roles.findByIdWithPermissions(roleId).map(RoleResponse::from)
                .orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND));
    }

    @PreAuthorize("hasAuthority('permission:read')")
    @Transactional(readOnly = true)
    public List<PermissionResponse> permissions() {
        return permissions.findAllByOrderByCodeAsc().stream().map(PermissionResponse::from).toList();
    }

    @PreAuthorize("hasAuthority('role:read')")
    @Transactional(readOnly = true)
    public List<RoleResponse> userRoles(UUID userId) {
        return users.findByIdWithRolesAndPermissions(userId)
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND))
                .getRoles().stream().map(RoleResponse::from).toList();
    }

    @PreAuthorize("hasAuthority('role:assign')")
    @Transactional
    public void assign(CustomUserPrincipal actor, UUID userId, UUID roleId) {
        if (actor.getId().equals(userId)) throw new AppException(ErrorCode.CANNOT_MODIFY_SELF);
        users.findByIdWithRolesAndPermissions(userId)
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND));
        User actorUser = users.findByIdWithRolesAndPermissions(actor.getId())
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND));
        Role role = roles.findByIdForUpdate(roleId).orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND));
        requireManageableRole(actorUser, role);
        if ("ROLE_GUEST".equals(role.getCode())) throw new AppException(ErrorCode.HIERARCHY_VIOLATION);
        int changed = jdbc.update("""
                INSERT INTO user_roles (user_id, role_id, assigned_by, assigned_at)
                VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT (user_id, role_id) DO NOTHING
                """, userId, roleId, actor.getId());
        if (changed > 0) auditLogs.save(new AuditLog(actorUser, actor.getUsername(),
                "RBAC_ROLE_ASSIGNED", "USER", userId.toString(), "Role assigned to user",
                Map.of("roleCode", role.getCode()), Instant.now()));
    }

    @PreAuthorize("hasAuthority('role:assign')")
    @Transactional
    public void revoke(CustomUserPrincipal actor, UUID userId, UUID roleId) {
        if (actor.getId().equals(userId)) throw new AppException(ErrorCode.CANNOT_MODIFY_SELF);
        User target = users.findByIdWithRolesAndPermissions(userId)
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND));
        User actorUser = users.findByIdWithRolesAndPermissions(actor.getId())
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND));
        Role role = roles.findByIdForUpdate(roleId).orElseThrow(() -> new AppException(ErrorCode.ROLE_NOT_FOUND));
        requireManageableRole(actorUser, role);
        if ("ROLE_SUPER_ADMIN".equals(role.getCode())
                && jdbc.queryForObject("SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE r.code = ?", Long.class, role.getCode()) <= 1) {
            throw new AppException(ErrorCode.CANNOT_DELETE_SUPER_ADMIN);
        }
        int changed = jdbc.update("DELETE FROM user_roles WHERE user_id = ? AND role_id = ?", userId, roleId);
        if (changed > 0) auditLogs.save(new AuditLog(actorUser, actor.getUsername(),
                "RBAC_ROLE_REVOKED", "USER", target.getId().toString(), "Role revoked from user",
                Map.of("roleCode", role.getCode()), Instant.now()));
    }

    private static void requireManageableRole(User actorUser, Role targetRole) {
        boolean isSuperAdmin = actorUser.getRoles().stream()
                .anyMatch(role -> "ROLE_SUPER_ADMIN".equals(role.getCode()));
        if (("ROLE_SUPER_ADMIN".equals(targetRole.getCode()) || "ROLE_ADMIN".equals(targetRole.getCode()))
                && !isSuperAdmin) {
            throw new AppException(ErrorCode.HIERARCHY_VIOLATION);
        }
        int actorMaxLevel = actorUser.getRoles().stream()
                .mapToInt(Role::getLevel)
                .max()
                .orElse(0);
        if (!isSuperAdmin && actorMaxLevel <= targetRole.getLevel()) {
            throw new AppException(ErrorCode.HIERARCHY_VIOLATION);
        }
    }

}
