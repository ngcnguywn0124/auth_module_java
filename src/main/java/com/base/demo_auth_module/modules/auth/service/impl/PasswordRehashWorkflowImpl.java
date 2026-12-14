package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.modules.auth.service.PasswordRehashWorkflow;

import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.modules.user.repository.UserRepository;

import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class PasswordRehashWorkflowImpl implements PasswordRehashWorkflow {
    private final UserRepository users;
    private final PasswordEncoder passwords;

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void rehashIfNeeded(UUID userId, String rawPassword) {
        User user = users.findByIdForUpdate(userId).orElse(null);
        if (user == null || user.getPasswordHash() == null) return;
        String currentHash = user.getPasswordHash();
        if (passwords.matches(rawPassword, currentHash) && passwords.upgradeEncoding(currentHash)) {
            user.changePassword(passwords.encode(rawPassword), Instant.now());
        }
    }
}
