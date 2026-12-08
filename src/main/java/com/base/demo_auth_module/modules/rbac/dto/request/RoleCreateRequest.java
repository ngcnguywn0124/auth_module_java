package com.base.demo_auth_module.modules.rbac.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;

public record RoleCreateRequest(@NotBlank @Pattern(regexp = "^[A-Z][A-Z0-9_]*$") @Size(max = 80) String code,
                                @NotBlank @Size(max = 100) String name,
                                @Size(max = 255) String description,
                                @NotNull @Size(max = 100) List<@NotBlank String> permissionCodes) { }
