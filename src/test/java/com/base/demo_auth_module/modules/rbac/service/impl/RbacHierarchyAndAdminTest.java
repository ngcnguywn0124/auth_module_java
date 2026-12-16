package com.base.demo_auth_module.modules.rbac.service.impl;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.rbac.dto.request.RoleCreateRequest;
import com.base.demo_auth_module.modules.rbac.entity.Permission;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.rbac.repository.PermissionRepository;
import com.base.demo_auth_module.modules.rbac.repository.RoleRepository;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.modules.user.repository.UserRepository;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RbacHierarchyAndAdminTest {

    private RoleRepository roles;
    private PermissionRepository permissions;
    private UserRepository users;
    private JdbcTemplate jdbc;
    private AuditLogRepository auditLogs;
    private RbacServiceImpl rbacService;
    private RoleAdministrationServiceImpl roleAdminService;

    @BeforeEach
    void setUp() {
        roles = mock(RoleRepository.class);
        permissions = mock(PermissionRepository.class);
        users = mock(UserRepository.class);
        jdbc = mock(JdbcTemplate.class);
        auditLogs = mock(AuditLogRepository.class);
        rbacService = new RbacServiceImpl(roles, permissions, users, jdbc, auditLogs);
        roleAdminService = new RoleAdministrationServiceImpl(roles, permissions, users, jdbc, auditLogs);
    }

    @Test
    void nonSuperAdminCannotAssignRoleWithEqualOrHigherLevel() {
        User actor = userWithRole("ROLE_MANAGER", 50, "role:assign");
        User target = userWithRole("ROLE_USER", 10, "profile:read");
        Role auditor = role("ROLE_AUDITOR", 60, true);
        Role manager = role("ROLE_MANAGER", 50, true);
        Role support = role("ROLE_SUPPORT_AGENT", 30, true);

        when(users.findByIdWithRolesAndPermissions(actor.getId())).thenReturn(Optional.of(actor));
        when(users.findByIdWithRolesAndPermissions(target.getId())).thenReturn(Optional.of(target));
        when(roles.findByIdForUpdate(auditor.getId())).thenReturn(Optional.of(auditor));
        when(roles.findByIdForUpdate(manager.getId())).thenReturn(Optional.of(manager));
        when(roles.findByIdForUpdate(support.getId())).thenReturn(Optional.of(support));

        CustomUserPrincipal actorPrincipal = new CustomUserPrincipal(actor);

        AppException higher = assertThrows(AppException.class,
                () -> rbacService.assign(actorPrincipal, target.getId(), auditor.getId()));
        assertEquals(ErrorCode.HIERARCHY_VIOLATION, higher.getErrorCode());

        AppException equal = assertThrows(AppException.class,
                () -> rbacService.assign(actorPrincipal, target.getId(), manager.getId()));
        assertEquals(ErrorCode.HIERARCHY_VIOLATION, equal.getErrorCode());

        when(jdbc.update(anyString(), eq(target.getId()), eq(support.getId()), eq(actor.getId()))).thenReturn(1);
        rbacService.assign(actorPrincipal, target.getId(), support.getId());
        verify(auditLogs).save(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void cannotModifySelfOrRevokeLastSuperAdmin() {
        User superAdmin = userWithRole("ROLE_SUPER_ADMIN", 100, "role:assign");
        Role superAdminRole = superAdmin.getRoles().iterator().next();
        User targetSuperAdmin = userWithRole("ROLE_SUPER_ADMIN", 100, "role:assign");

        CustomUserPrincipal principal = new CustomUserPrincipal(superAdmin);

        AppException selfError = assertThrows(AppException.class,
                () -> rbacService.assign(principal, superAdmin.getId(), superAdminRole.getId()));
        assertEquals(ErrorCode.CANNOT_MODIFY_SELF, selfError.getErrorCode());

        when(users.findByIdWithRolesAndPermissions(superAdmin.getId())).thenReturn(Optional.of(superAdmin));
        when(users.findByIdWithRolesAndPermissions(targetSuperAdmin.getId())).thenReturn(Optional.of(targetSuperAdmin));
        when(roles.findByIdForUpdate(superAdminRole.getId())).thenReturn(Optional.of(superAdminRole));
        when(jdbc.queryForObject(anyString(), eq(Long.class), eq("ROLE_SUPER_ADMIN"))).thenReturn(1L);

        AppException lastSuperAdmin = assertThrows(AppException.class,
                () -> rbacService.revoke(principal, targetSuperAdmin.getId(), superAdminRole.getId()));
        assertEquals(ErrorCode.CANNOT_DELETE_SUPER_ADMIN, lastSuperAdmin.getErrorCode());
    }

    @Test
    void nonSuperAdminCannotEditCustomRoleAssignedToAdmin() {
        User adminActor = userWithRole("ROLE_ADMIN", 80, "role:update", "content:read");
        Role customRole = role("ROLE_CUSTOM_REVIEWER", 0, false);

        when(users.findByIdWithRolesAndPermissions(adminActor.getId())).thenReturn(Optional.of(adminActor));
        when(roles.findByIdForUpdate(customRole.getId())).thenReturn(Optional.of(customRole));
        when(jdbc.queryForObject(anyString(), eq(Long.class), eq(customRole.getId()))).thenReturn(1L);

        AppException ex = assertThrows(AppException.class,
                () -> roleAdminService.update(new CustomUserPrincipal(adminActor), customRole.getId(),
                        "Custom Reviewer", "Updated", List.of("content:read")));
        assertEquals(ErrorCode.HIERARCHY_VIOLATION, ex.getErrorCode());
    }

    @Test
    void roleCreateRequestEnforcesRolePrefixMatchingDatabaseCheckConstraint() {
        try (var factory = Validation.buildDefaultValidatorFactory()) {
            Validator validator = factory.getValidator();
            assertFalse(validator.validate(
                    new RoleCreateRequest("EDITOR", "Editor", "Missing prefix", List.of())).isEmpty());
            assertTrue(validator.validate(
                    new RoleCreateRequest("ROLE_CONTENT_REVIEWER", "Reviewer", "Valid", List.of())).isEmpty());
        }
    }

    private static User userWithRole(String roleCode, int level, String... permissionCodes) {
        User user = new User(roleCode.toLowerCase() + "@example.test", "hash", roleCode, "ACTIVE");
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        user.activate(Instant.now());
        Role role = role(roleCode, level, true);
        for (String code : permissionCodes) {
            Permission permission = mock(Permission.class);
            when(permission.getCode()).thenReturn(code);
            role.getPermissions().add(permission);
        }
        user.addRole(role);
        return user;
    }

    private static Role role(String code, int level, boolean system) {
        Role role = new Role(code, code, code);
        ReflectionTestUtils.setField(role, "id", UUID.randomUUID());
        ReflectionTestUtils.setField(role, "level", level);
        ReflectionTestUtils.setField(role, "system", system);
        return role;
    }
}
