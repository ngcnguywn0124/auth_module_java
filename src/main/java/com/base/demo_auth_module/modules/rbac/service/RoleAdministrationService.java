package com.base.demo_auth_module.modules.rbac.service;

import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;

import java.util.List;
import java.util.UUID;

public interface RoleAdministrationService {
    RbacService.RoleView create(CustomUserPrincipal actor, String code, String name,
                                String description, List<String> permissionCodes);
    RbacService.RoleView update(CustomUserPrincipal actor, UUID roleId, String name,
                                String description, List<String> permissionCodes);
    void delete(CustomUserPrincipal actor, UUID roleId);
}
