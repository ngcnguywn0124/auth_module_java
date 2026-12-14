package com.base.demo_auth_module.modules.rbac.controller;


import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.rbac.dto.request.RoleAssignmentRequest;
import com.base.demo_auth_module.modules.rbac.dto.request.RoleCreateRequest;
import com.base.demo_auth_module.modules.rbac.dto.request.RoleUpdateRequest;
import com.base.demo_auth_module.modules.rbac.dto.response.MessageResponse;
import com.base.demo_auth_module.modules.rbac.dto.response.RoleResponse;
import com.base.demo_auth_module.modules.rbac.dto.response.PermissionResponse;
import com.base.demo_auth_module.modules.rbac.service.RbacService;
import com.base.demo_auth_module.modules.rbac.service.RoleAdministrationService;

import com.base.demo_auth_module.common.response.ApiResponse;
import jakarta.validation.Valid;

import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpStatus;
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
    public ResponseEntity<ApiResponse<List<RoleResponse>>> roles() {
        return ResponseEntity.ok(ApiResponse.ok(rbacService.roles()));
    }

    @GetMapping("/roles/{roleId}")
    @PreAuthorize("hasAuthority('role:read')")
    public ResponseEntity<ApiResponse<RoleResponse>> role(@PathVariable UUID roleId) {
        return ResponseEntity.ok(ApiResponse.ok(rbacService.role(roleId)));
    }

    @PostMapping("/roles")
    @PreAuthorize("hasAuthority('role:create')")
    public ResponseEntity<ApiResponse<RoleResponse>> createRole(@AuthenticationPrincipal CustomUserPrincipal actor,
                                                         @Valid @RequestBody RoleCreateRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(roleAdministrationService.create(actor,
                request.code(), request.name(), request.description(), request.permissionCodes())));
    }

    @PatchMapping("/roles/{roleId}")
    @PreAuthorize("hasAuthority('role:update')")
    public ResponseEntity<ApiResponse<RoleResponse>> updateRole(@AuthenticationPrincipal CustomUserPrincipal actor,
                                                         @PathVariable UUID roleId,
                                                         @Valid @RequestBody RoleUpdateRequest request) {
        return ResponseEntity.ok(ApiResponse.ok(roleAdministrationService.update(actor, roleId, request.name(),
                request.description(), request.permissionCodes())));
    }

    @DeleteMapping("/roles/{roleId}")
    @PreAuthorize("hasAuthority('role:delete')")
    public ResponseEntity<ApiResponse<MessageResponse>> deleteRole(@AuthenticationPrincipal CustomUserPrincipal actor,
                                           @PathVariable UUID roleId) {
        roleAdministrationService.delete(actor, roleId);
        return ResponseEntity.ok(ApiResponse.ok(new MessageResponse("Role deleted.")));
    }

    @GetMapping("/permissions")
    @PreAuthorize("hasAuthority('permission:read')")
    public ResponseEntity<ApiResponse<List<PermissionResponse>>> permissions() {
        return ResponseEntity.ok(ApiResponse.ok(rbacService.permissions()));
    }

    @GetMapping("/users/{userId}/roles")
    @PreAuthorize("hasAuthority('role:read')")
    public ResponseEntity<ApiResponse<List<RoleResponse>>> userRoles(@PathVariable UUID userId) {
        return ResponseEntity.ok(ApiResponse.ok(rbacService.userRoles(userId)));
    }

    @PostMapping("/users/{userId}/roles")
    @PreAuthorize("hasAuthority('role:assign')")
    public ResponseEntity<ApiResponse<MessageResponse>> assign(@AuthenticationPrincipal CustomUserPrincipal actor,
                                       @PathVariable UUID userId,
                                       @Valid @RequestBody RoleAssignmentRequest request) {
        rbacService.assign(actor, userId, request.roleId());
        return ResponseEntity.ok(ApiResponse.ok(new MessageResponse("Role assigned.")));
    }

    @DeleteMapping("/users/{userId}/roles/{roleId}")
    @PreAuthorize("hasAuthority('role:assign')")
    public ResponseEntity<ApiResponse<MessageResponse>> revoke(@AuthenticationPrincipal CustomUserPrincipal actor,
                                       @PathVariable UUID userId, @PathVariable UUID roleId) {
        rbacService.revoke(actor, userId, roleId);
        return ResponseEntity.ok(ApiResponse.ok(new MessageResponse("Role revoked.")));
    }

}
