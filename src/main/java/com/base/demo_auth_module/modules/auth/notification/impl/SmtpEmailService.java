package com.base.demo_auth_module.modules.auth.notification.impl;

import com.base.demo_auth_module.modules.auth.notification.EmailService;


import com.base.demo_auth_module.config.AppMailProperties;
import com.base.demo_auth_module.config.VerificationProperties;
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
    private final VerificationProperties verificationProperties;

    @Override
    @Async("authMailExecutor")
    public void sendVerification(String recipient, String code) {
        send(recipient, code, "Verify your email address", "Enter this verification code in the app:");
    }

    @Override
    @Async("authMailExecutor")
    public void sendPasswordReset(String recipient, String code) {
        send(recipient, code, "Reset your password", "Enter this password reset code in the app:");
    }

    private void send(String recipient, String code, String subject, String instruction) {
        if (!properties.isEnabled()) return;
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(properties.getFrom());
        message.setTo(recipient);
        message.setSubject(subject);
        message.setText(instruction + "\n\n" + code + "\n\nThis code expires in "
                + verificationProperties.getOtpExpirationMinutes() + " minutes and can only be used once.");
        mailSender.send(message);
    }
}
