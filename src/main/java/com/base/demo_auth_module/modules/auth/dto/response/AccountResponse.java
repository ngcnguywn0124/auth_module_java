package com.base.demo_auth_module.modules.auth.dto.response;

import java.util.UUID;

public record AccountResponse(UUID id, String email, String fullName) { }
