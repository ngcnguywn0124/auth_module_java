package com.base.demo_auth_module.modules.rbac.service;

import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.rbac.dto.response.PermissionResponse;
import com.base.demo_auth_module.modules.rbac.dto.response.RoleResponse;

import java.util.List;
import java.util.UUID;

public interface RbacService {
    List<RoleResponse> roles();
    RoleResponse role(UUID roleId);
    List<PermissionResponse> permissions();
    List<RoleResponse> userRoles(UUID userId);
    void assign(CustomUserPrincipal actor, UUID userId, UUID roleId);
    void revoke(CustomUserPrincipal actor, UUID userId, UUID roleId);

}
