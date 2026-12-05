package com.base.demo_auth_module.modules.auth.service;

import com.base.demo_auth_module.modules.user.entity.User;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.*;

class LoginAttemptPolicyTest {
    @Test
    void locksAfterConfiguredFailuresAndUnlocksAfterDeadline() {
        User user = new User("member@example.test", "encoded", "Member", "ACTIVE");
        Instant now = Instant.now();

        for (int attempt = 1; attempt < 5; attempt++) {
            assertFalse(user.recordFailedLogin(now, 5, now.plus(15, ChronoUnit.MINUTES)));
        }
        assertTrue(user.recordFailedLogin(now, 5, now.plus(15, ChronoUnit.MINUTES)));
        assertEquals("LOCKED", user.getStatus());
        assertNotNull(user.getLockedUntil());
        assertTrue(user.unlockIfExpired(now.plus(16, ChronoUnit.MINUTES)));
        assertEquals("ACTIVE", user.getStatus());
        assertEquals(0, user.getFailedLoginAttempts());
        assertNull(user.getLockedUntil());
    }
}
