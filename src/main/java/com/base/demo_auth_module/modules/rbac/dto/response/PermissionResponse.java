package com.base.demo_auth_module.modules.rbac.dto.response;

import com.base.demo_auth_module.modules.rbac.entity.Permission;
import java.util.UUID;

public record PermissionResponse(UUID id, String code, String resource, String action) {
    public static PermissionResponse from(Permission permission) {
        return new PermissionResponse(permission.getId(), permission.getCode(),
                permission.getResource(), permission.getAction());
    }
}
