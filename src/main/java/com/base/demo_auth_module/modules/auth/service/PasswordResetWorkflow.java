package com.base.demo_auth_module.modules.auth.service;

public interface PasswordResetWorkflow {
    ResetRequest request(String email);
    void complete(String rawToken, String newPassword);

    record ResetRequest(String email, String rawToken) { }
}
