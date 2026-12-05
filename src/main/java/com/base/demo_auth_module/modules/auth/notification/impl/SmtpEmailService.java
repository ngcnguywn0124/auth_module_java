package com.base.demo_auth_module.modules.auth.notification.impl;

import com.base.demo_auth_module.modules.auth.notification.EmailService;


import com.base.demo_auth_module.config.AppMailProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;
import org.springframework.scheduling.annotation.Async;

@Service
@RequiredArgsConstructor
public class SmtpEmailService implements EmailService {
    private final JavaMailSender mailSender;
    private final AppMailProperties properties;

    @Override
    @Async("authMailExecutor")
    public void sendVerification(String recipient, String rawToken) {
        send(recipient, rawToken, properties.getVerificationUrl(), "Verify your email address", "verify your email");
    }

    @Override
    @Async("authMailExecutor")
    public void sendPasswordReset(String recipient, String rawToken) {
        send(recipient, rawToken, properties.getPasswordResetUrl(), "Reset your password", "reset your password");
    }

    private void send(String recipient, String rawToken, String url, String subject, String action) {
        if (!properties.isEnabled()) return;
        String separator = url.contains("?") ? "&" : "?";
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(properties.getFrom());
        message.setTo(recipient);
        message.setSubject(subject);
        message.setText("Open this link to " + action + ": " + url
                + separator + "token=" + rawToken);
        mailSender.send(message);
    }
}
