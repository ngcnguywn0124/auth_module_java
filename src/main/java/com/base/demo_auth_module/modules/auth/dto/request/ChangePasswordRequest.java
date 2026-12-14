package com.base.demo_auth_module.modules.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import com.base.demo_auth_module.common.validation.StrongPassword;

public record ChangePasswordRequest(@NotBlank @Size(max = 128) String currentPassword,
                                    @NotBlank @Size(min = 12, max = 128) @StrongPassword String newPassword) { }
