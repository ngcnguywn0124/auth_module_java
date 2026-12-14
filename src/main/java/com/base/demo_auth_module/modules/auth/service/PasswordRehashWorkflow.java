package com.base.demo_auth_module.modules.auth.service;

import java.util.UUID;

public interface PasswordRehashWorkflow {
    void rehashIfNeeded(UUID userId, String rawPassword);
}
