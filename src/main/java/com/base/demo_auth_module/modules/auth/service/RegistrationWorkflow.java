package com.base.demo_auth_module.modules.auth.service;

public interface RegistrationWorkflow {
    PendingRegistration createPending(String email, String password, String fullName);
    void verifyEmail(String rawToken);
    PendingRegistration resendVerification(String email);

    record PendingRegistration(String email, String rawToken) { }
}
