package com.base.demo_auth_module.modules.auth.dto.request;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import com.base.demo_auth_module.common.validation.StrongPassword;

public record RegisterRequest(@NotBlank @Email @Size(max = 254) String email,
                              @NotBlank @Size(min = 12, max = 128) @StrongPassword String password,
                              @NotBlank @Size(max = 150) String fullName) { }
