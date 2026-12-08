package com.base.demo_auth_module.modules.rbac.dto.response;

import com.base.demo_auth_module.modules.rbac.entity.Permission;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import java.util.List;
import java.util.UUID;

public record RoleResponse(UUID id, String code, String name, String description,
                           boolean system, List<String> permissions) {
    public static RoleResponse from(Role role) {
        return new RoleResponse(role.getId(), role.getCode(), role.getName(), role.getDescription(),
                role.isSystem(), role.getPermissions().stream().map(Permission::getCode).sorted().toList());
    }
}
