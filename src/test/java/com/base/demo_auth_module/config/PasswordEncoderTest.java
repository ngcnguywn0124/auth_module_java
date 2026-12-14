package com.base.demo_auth_module.config;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.junit.jupiter.api.Assertions.*;

class PasswordEncoderTest {
    @Test
    void storesArgon2HashAndVerifiesOnlyMatchingPassword() {
        PasswordEncoder encoder = new PasswordEncoderConfig().passwordEncoder();
        String raw = "a-long-unique-passphrase";
        String encoded = encoder.encode(raw);

        assertNotEquals(raw, encoded);
        assertTrue(encoded.startsWith("$argon2id$"));
        assertTrue(encoder.matches(raw, encoded));
        assertFalse(encoder.matches("another-passphrase", encoded));
    }
}
