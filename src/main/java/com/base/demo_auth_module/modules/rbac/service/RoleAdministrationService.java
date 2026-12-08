package com.base.demo_auth_module.modules.rbac.service;

import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.rbac.dto.response.RoleResponse;

import java.util.List;
import java.util.UUID;

public interface RoleAdministrationService {
    RoleResponse create(CustomUserPrincipal actor, String code, String name,
                                String description, List<String> permissionCodes);
    RoleResponse update(CustomUserPrincipal actor, UUID roleId, String name,
                                String description, List<String> permissionCodes);
    void delete(CustomUserPrincipal actor, UUID roleId);
}
