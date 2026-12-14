package com.base.demo_auth_module.modules.rbac.dto.request;

import jakarta.validation.constraints.NotNull;
import java.util.UUID;

public record RoleAssignmentRequest(@NotNull UUID roleId) { }
