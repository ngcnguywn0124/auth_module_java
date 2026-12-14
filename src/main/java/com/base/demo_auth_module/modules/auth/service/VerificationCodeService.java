package com.base.demo_auth_module.modules.auth.service;

import com.base.demo_auth_module.config.VerificationProperties;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.HexFormat;

/** Generates short-lived OTPs and stores only keyed digests. */
@Component
public class VerificationCodeService {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private final byte[] key;

    public VerificationCodeService(VerificationProperties properties) {
        this.key = properties.getHmacKey().getBytes(StandardCharsets.UTF_8);
    }

    public String generate() {
        String digits = Integer.toString(RANDOM.nextInt(1_000_000));
        return "0".repeat(6 - digits.length()) + digits;
    }

    public String digest(String code) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
            return HexFormat.of().formatHex(mac.doFinal(code.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("HMAC-SHA-256 is unavailable", exception);
        }
    }
}
