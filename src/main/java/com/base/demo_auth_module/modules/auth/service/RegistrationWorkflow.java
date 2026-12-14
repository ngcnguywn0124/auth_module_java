package com.base.demo_auth_module.modules.auth.service;

public interface RegistrationWorkflow {
    PendingRegistration createPending(String email, String password, String fullName);
    boolean verifyEmail(String email, String code);
    PendingRegistration resendVerification(String email);

    record PendingRegistration(String email, String code) { }
}
