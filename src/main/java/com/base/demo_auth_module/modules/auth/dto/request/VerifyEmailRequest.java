package com.base.demo_auth_module.modules.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Pattern;

public record VerifyEmailRequest(@NotBlank @Email @Size(max = 254) String email,
                                 @NotBlank @Pattern(regexp = "[0-9]{6}") String code) { }
