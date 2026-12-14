package com.base.demo_auth_module.modules.auth.service;

public interface PasswordResetWorkflow {
    ResetRequest request(String email);
    boolean complete(String email, String code, String newPassword);

    record ResetRequest(String email, String code) { }
}
