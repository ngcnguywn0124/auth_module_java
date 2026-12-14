package com.base.demo_auth_module.modules.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Pattern;
import com.base.demo_auth_module.common.validation.StrongPassword;

public record ResetPasswordRequest(@NotBlank @Email @Size(max = 254) String email,
                                   @NotBlank @Pattern(regexp = "[0-9]{6}") String code,
                                   @NotBlank @Size(min = 12, max = 128) @StrongPassword String newPassword) { }
