package com.base.demo_auth_module.modules.auth.service;

public interface LoginAttemptWorkflow {
    void unlockIfExpired(String email);
    void recordBadCredentials(String email);
    void recordSuccess(String email);
}
