package com.base.demo_auth_module.modules.auth.service;

import java.util.UUID;

public interface PasswordChangeWorkflow {
    void change(UUID userId, UUID currentSessionId, String currentPassword, String newPassword);
}
