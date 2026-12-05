package com.base.demo_auth_module.modules.rbac.controller;


import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.rbac.service.RbacService;
import com.base.demo_auth_module.modules.rbac.service.RoleAdministrationService;

import com.base.demo_auth_module.common.response.ApiResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("${api.prefix:/api/v1}")
@RequiredArgsConstructor
@SecurityRequirement(name = "bearerAuth")
public class RbacController {
    private final RbacService rbacService;
    private final RoleAdministrationService roleAdministrationService;

    @GetMapping("/roles")
    @PreAuthorize("hasAuthority('role:read')")
    public ApiResponse<List<RbacService.RoleView>> roles() {
        return ApiResponse.ok(rbacService.roles());
    }

    @PostMapping("/roles")
    @PreAuthorize("hasAuthority('role:create')")
    public ApiResponse<RbacService.RoleView> createRole(@AuthenticationPrincipal CustomUserPrincipal actor,
                                                         @Valid @RequestBody RoleCreateRequest request) {
        return ApiResponse.ok(roleAdministrationService.create(actor, request.code(), request.name(),
                request.description(), request.permissionCodes()));
    }

    @PatchMapping("/roles/{roleId}")
    @PreAuthorize("hasAuthority('role:update')")
    public ApiResponse<RbacService.RoleView> updateRole(@AuthenticationPrincipal CustomUserPrincipal actor,
                                                         @PathVariable UUID roleId,
                                                         @Valid @RequestBody RoleUpdateRequest request) {
        return ApiResponse.ok(roleAdministrationService.update(actor, roleId, request.name(),
                request.description(), request.permissionCodes()));
    }

    @DeleteMapping("/roles/{roleId}")
    @PreAuthorize("hasAuthority('role:delete')")
    public ApiResponse<Message> deleteRole(@AuthenticationPrincipal CustomUserPrincipal actor,
                                           @PathVariable UUID roleId) {
        roleAdministrationService.delete(actor, roleId);
        return ApiResponse.ok(new Message("Role deleted."));
    }

    @GetMapping("/permissions")
    @PreAuthorize("hasAuthority('permission:read')")
    public ApiResponse<List<RbacService.PermissionView>> permissions() {
        return ApiResponse.ok(rbacService.permissions());
    }

    @GetMapping("/users/{userId}/roles")
    @PreAuthorize("hasAuthority('role:read')")
    public ApiResponse<List<RbacService.RoleView>> userRoles(@PathVariable UUID userId) {
        return ApiResponse.ok(rbacService.userRoles(userId));
    }

    @PostMapping("/users/{userId}/roles")
    @PreAuthorize("hasAuthority('role:assign')")
    public ApiResponse<Message> assign(@AuthenticationPrincipal CustomUserPrincipal actor,
                                       @PathVariable UUID userId,
                                       @Valid @RequestBody RoleAssignmentRequest request) {
        rbacService.assign(actor, userId, request.roleId());
        return ApiResponse.ok(new Message("Role assigned."));
    }

    @DeleteMapping("/users/{userId}/roles/{roleId}")
    @PreAuthorize("hasAuthority('role:assign')")
    public ApiResponse<Message> revoke(@AuthenticationPrincipal CustomUserPrincipal actor,
                                       @PathVariable UUID userId, @PathVariable UUID roleId) {
        rbacService.revoke(actor, userId, roleId);
        return ApiResponse.ok(new Message("Role revoked."));
    }

    public record RoleAssignmentRequest(@NotNull UUID roleId) { }
    public record RoleCreateRequest(@NotBlank @Pattern(regexp = "^[A-Z][A-Z0-9_]*$") @Size(max = 80) String code,
                                    @NotBlank @Size(max = 100) String name,
                                    @Size(max = 255) String description,
                                    @NotNull @Size(max = 100) List<@NotBlank String> permissionCodes) { }
    public record RoleUpdateRequest(@NotBlank @Size(max = 100) String name,
                                    @Size(max = 255) String description,
                                    @NotNull @Size(max = 100) List<@NotBlank String> permissionCodes) { }
    public record Message(String message) { }
}
