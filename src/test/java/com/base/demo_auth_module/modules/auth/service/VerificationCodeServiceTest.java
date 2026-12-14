package com.base.demo_auth_module.modules.auth.service;

import com.base.demo_auth_module.config.VerificationProperties;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class VerificationCodeServiceTest {
    @Test
    void generatesSixAsciiDigitsAndKeyedDigest() {
        VerificationProperties properties = new VerificationProperties();
        properties.setHmacKey("a-secure-test-verification-hmac-key-32-bytes");
        VerificationCodeService service = new VerificationCodeService(properties);

        String code = service.generate();
        assertTrue(code.matches("[0-9]{6}"));
        assertEquals(64, service.digest(code).length());
        assertEquals(service.digest(code), service.digest(code));

        VerificationProperties otherProperties = new VerificationProperties();
        otherProperties.setHmacKey("a-different-test-verification-hmac-key-32-bytes");
        assertNotEquals(service.digest(code), new VerificationCodeService(otherProperties).digest(code));
    }
}
