package com.base.demo_auth_module.modules.auth.entity;

import com.base.demo_auth_module.modules.user.entity.User;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;

class UserVerificationTest {
    @Test
    void retainsDestinationRequiredBySchema() {
        User user = mock(User.class);
        String destination = "person@example.test";
        UserVerification verification = new UserVerification(user, "EMAIL_VERIFY", "LINK", destination,
                "a".repeat(64), (short) 5, Instant.now(), Instant.now().plusSeconds(900));

        assertEquals(destination, verification.getDestination());
    }
}
