package com.base.demo_auth_module.modules.auth.notification;



public interface EmailService {
    void sendVerification(String recipient, String code);
    void sendPasswordReset(String recipient, String code);
}
