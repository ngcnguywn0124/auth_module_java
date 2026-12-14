package com.base.demo_auth_module.modules.auth.token.impl;

import com.base.demo_auth_module.modules.auth.token.impl.JwtServiceImpl;

import com.base.demo_auth_module.config.JwtProperties;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {
    private KeyPair active;
    private JwtServiceImpl service;
    private JwtProperties properties;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        active = generator.generateKeyPair();
        properties = new JwtProperties();
        properties.setPrivateKeyPem(pem("PRIVATE KEY", active.getPrivate().getEncoded()));
        properties.setPublicKeyPem(pem("PUBLIC KEY", active.getPublic().getEncoded()));
        properties.setKeyId("current");
        properties.setIssuer("https://issuer.example.test");
        properties.setAudience("auth-api");
        properties.setAccessTokenExpiration(Duration.ofMinutes(10));
        service = new JwtServiceImpl(properties);
        service.initializeKeys();
    }

    @Test
    void acceptsCorrectlySignedTokenAndPublishesPublicJwk() {
        UUID userId = UUID.randomUUID();
        String token = service.createAccessToken(userId, UUID.randomUUID(), List.of("ROLE_USER", "profile:read"));

        assertTrue(service.isValid(token));
        assertEquals(userId, service.getSubject(token));
        assertEquals(1, service.jwks().size());
        assertEquals("current", service.jwks().getFirst().get("kid"));
        assertFalse(service.jwks().getFirst().containsKey("d"));
    }

    @Test
    void rejectsExpiredWrongIssuerWrongAudienceUnknownKidAndNonRs256Tokens() {
        Instant now = Instant.now();
        UUID userId = UUID.randomUUID();
        assertFalse(service.isValid(signed("current", "https://issuer.example.test", "auth-api", now.minusSeconds(60))));
        assertFalse(service.isValid(signed("current", "https://attacker.example.test", "auth-api", now.plusSeconds(60))));
        assertFalse(service.isValid(signed("current", "https://issuer.example.test", "other-api", now.plusSeconds(60))));
        assertFalse(service.isValid(signed("unknown", "https://issuer.example.test", "auth-api", now.plusSeconds(60))));
        assertFalse(service.isValid(Jwts.builder().subject(userId.toString())
                .issuer("https://issuer.example.test").audience().add("auth-api").and()
                .issuedAt(Date.from(now)).expiration(Date.from(now.plusSeconds(60)))
                .id(UUID.randomUUID().toString())
                .claim("sid", UUID.randomUUID().toString())
                .signWith(Keys.hmacShaKeyFor(new byte[32]), Jwts.SIG.HS256).compact()));
    }

    @Test
    void acceptsPreviousPublicKeyDuringRotationOverlap() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair previous = generator.generateKeyPair();
        properties.setPreviousKeyId("previous");
        properties.setPreviousPublicKeyPem(pem("PUBLIC KEY", previous.getPublic().getEncoded()));
        service = new JwtServiceImpl(properties);
        service.initializeKeys();
        String priorToken = Jwts.builder().header().keyId("previous").and()
                .subject(UUID.randomUUID().toString()).issuer("https://issuer.example.test")
                .audience().add("auth-api").and().issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(60))).id(UUID.randomUUID().toString())
                .claim("sid", UUID.randomUUID().toString())
                .signWith(previous.getPrivate(), Jwts.SIG.RS256).compact();

        assertTrue(service.isValid(priorToken));
        assertEquals(2, service.jwks().size());
    }

    private String signed(String kid, String issuer, String audience, Instant expiresAt) {
        Instant now = Instant.now();
        return Jwts.builder().header().keyId(kid).and()
                .subject(UUID.randomUUID().toString()).issuer(issuer).audience().add(audience).and()
                .issuedAt(Date.from(now)).expiration(Date.from(expiresAt)).id(UUID.randomUUID().toString())
                .claim("sid", UUID.randomUUID().toString())
                .signWith(active.getPrivate(), Jwts.SIG.RS256).compact();
    }

    private static String pem(String label, byte[] data) {
        return "-----BEGIN " + label + "-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(data)
                + "\n-----END " + label + "-----";
    }
}
