package com.base.demo_auth_module.modules.rbac.service;

import com.base.demo_auth_module.modules.rbac.entity.Permission;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;

import java.util.List;
import java.util.UUID;

public interface RbacService {
    List<RoleView> roles();
    List<PermissionView> permissions();
    List<RoleView> userRoles(UUID userId);
    void assign(CustomUserPrincipal actor, UUID userId, UUID roleId);
    void revoke(CustomUserPrincipal actor, UUID userId, UUID roleId);

    record RoleView(UUID id, String code, String name, String description,
                    boolean system, List<String> permissions) {
        public static RoleView from(Role role) {
            return new RoleView(role.getId(), role.getCode(), role.getName(), role.getDescription(),
                    role.isSystem(), role.getPermissions().stream().map(Permission::getCode).sorted().toList());
        }
    }

    record PermissionView(UUID id, String code, String resource, String action) {
        public static PermissionView from(Permission permission) {
            return new PermissionView(permission.getId(), permission.getCode(),
                    permission.getResource(), permission.getAction());
        }
    }
}
