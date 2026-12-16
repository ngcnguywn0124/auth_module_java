package com.base.demo_auth_module.modules.auth.token.impl;

import com.base.demo_auth_module.modules.auth.token.JwtService;

import com.base.demo_auth_module.modules.rbac.entity.Permission;
import com.base.demo_auth_module.modules.user.entity.User;

import com.base.demo_auth_module.config.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class JwtServiceImpl implements JwtService {
    private final JwtProperties properties;
    private final KeyFactory rsaFactory = createFactory();
    private PrivateKey signingKey;
    private Map<String, PublicKey> verificationKeys;

    @PostConstruct
    void initializeKeys() {
        try {
            signingKey = rsaFactory.generatePrivate(new PKCS8EncodedKeySpec(decodePem(properties.getPrivateKeyPem(), "PRIVATE KEY")));
            Map<String, PublicKey> keys = new LinkedHashMap<>();
            PublicKey activePublicKey = readPublic(properties.getPublicKeyPem());
            if (!(signingKey instanceof RSAPrivateCrtKey privateCrt)
                    || !(activePublicKey instanceof RSAPublicKey activeRsa)
                    || !privateCrt.getModulus().equals(activeRsa.getModulus())
                    || activeRsa.getModulus().bitLength() < 2048) {
                throw new IllegalStateException("Active RSA key pair must match and be at least 2048 bits");
            }
            byte[] challenge = UUID.randomUUID().toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
            java.security.Signature signer = java.security.Signature.getInstance("SHA256withRSA");
            signer.initSign(signingKey);
            signer.update(challenge);
            byte[] signature = signer.sign();
            signer.initVerify(activePublicKey);
            signer.update(challenge);
            if (!signer.verify(signature)) throw new IllegalStateException("Configured RSA key pair does not match");
            keys.put(properties.getKeyId(), activePublicKey);
            if (StringUtils.hasText(properties.getPreviousKeyId()) != StringUtils.hasText(properties.getPreviousPublicKeyPem())) {
                throw new IllegalStateException("Previous JWT key id and public key must be configured together");
            }
            if (StringUtils.hasText(properties.getPreviousKeyId())) {
                PublicKey previous = readPublic(properties.getPreviousPublicKeyPem());
                if (!(previous instanceof RSAPublicKey previousRsa) || previousRsa.getModulus().bitLength() < 2048) {
                    throw new IllegalStateException("Previous RSA public key must be at least 2048 bits");
                }
                keys.put(properties.getPreviousKeyId(), previous);
            }
            verificationKeys = Map.copyOf(keys);
        } catch (Exception exception) {
            throw new IllegalStateException("Invalid RS256 key configuration", exception);
        }
    }

    public String createAccessToken(User user, UUID sessionId) {
        List<String> authorities = user.getRoles().stream()
                .flatMap(role -> java.util.stream.Stream.concat(
                        java.util.stream.Stream.of(role.getCode()),
                        role.getPermissions().stream().map(Permission::getCode)))
                .distinct().sorted().toList();
        return createAccessToken(user.getId(), sessionId, authorities);
    }

    String createAccessToken(UUID subject, UUID sessionId, List<String> authorities) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId(properties.getKeyId()).and()
                .subject(subject.toString())
                .issuer(properties.getIssuer())
                .audience().add(properties.getAudience()).and()
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(properties.getAccessTokenExpiration())))
                .id(UUID.randomUUID().toString())
                .claim("sid", sessionId.toString())
                .claim("authorities", authorities)
                .signWith(signingKey, Jwts.SIG.RS256)
                .compact();
    }

    public long getAccessTokenExpiresInSeconds() {
        return properties.getAccessTokenExpiration().toSeconds();
    }

    @Override
    public VerifiedAccessToken verifyAccessToken(String token) {
        Claims claims = validate(token).getPayload();
        try {
            UUID userId = UUID.fromString(claims.getSubject());
            UUID sessionId = UUID.fromString(claims.get("sid", String.class));
            return new VerifiedAccessToken(userId, sessionId);
        } catch (IllegalArgumentException | NullPointerException exception) {
            throw new JwtException("Invalid token claims", exception);
        }
    }

    @Override
    public UUID getSubject(String token) {
        return verifyAccessToken(token).userId();
    }

    @Override
    public UUID getSessionId(String token) {
        return verifyAccessToken(token).sessionId();
    }

    public boolean isValid(String token) {
        try {
            validate(token);
            return true;
        } catch (JwtException | IllegalArgumentException exception) {
            return false;
        }
    }

    public List<Map<String, String>> jwks() {
        return verificationKeys.entrySet().stream().map(entry -> {
            RSAPublicKey key = (RSAPublicKey) entry.getValue();
            return Map.of("kty", "RSA", "use", "sig", "alg", "RS256", "kid", entry.getKey(),
                    "n", base64UrlUnsigned(key.getModulus().toByteArray()),
                    "e", base64UrlUnsigned(key.getPublicExponent().toByteArray()));
        }).toList();
    }

    private Jws<Claims> validate(String compactToken) {
        if (!StringUtils.hasText(compactToken) || compactToken.length() > 8192) {
            throw new JwtException("Malformed token");
        }
        String[] parts = compactToken.split("\\.", -1);
        if (parts.length != 3) throw new JwtException("Malformed token");
        String kid;
        try {
            String headerJson = new String(Base64.getUrlDecoder().decode(parts[0]), java.nio.charset.StandardCharsets.UTF_8);
            tools.jackson.databind.JsonNode header = HEADER_MAPPER.readTree(headerJson);
            if (!"RS256".equals(header.path("alg").asString(""))) throw new JwtException("Unexpected signing algorithm");
            kid = header.path("kid").asString("");
        } catch (tools.jackson.core.JacksonException | IllegalArgumentException exception) {
            throw new JwtException("Malformed token header", exception);
        }
        PublicKey verificationKey = verificationKeys.get(kid);
        if (verificationKey == null) throw new JwtException("Unknown signing key");
        Jws<Claims> parsed = Jwts.parser()
                .verifyWith(verificationKey)
                .requireIssuer(properties.getIssuer())
                .requireAudience(properties.getAudience())
                .build().parseSignedClaims(compactToken);
        Claims claims = parsed.getPayload();
        if (!StringUtils.hasText(claims.getSubject()) || !StringUtils.hasText(claims.getId())
                || !StringUtils.hasText(claims.get("sid", String.class))) {
            throw new JwtException("Required token claims are missing");
        }
        try {
            UUID.fromString(claims.getSubject());
        } catch (IllegalArgumentException exception) {
            throw new JwtException("Invalid token subject", exception);
        }
        return parsed;
    }

    private static final tools.jackson.databind.ObjectMapper HEADER_MAPPER =
            new tools.jackson.databind.ObjectMapper();

    private PublicKey readPublic(String pem) throws Exception {
        return rsaFactory.generatePublic(new X509EncodedKeySpec(decodePem(pem, "PUBLIC KEY")));
    }

    private static byte[] decodePem(String pem, String label) {
        String normalized = pem.replace("\\n", "\n").trim()
                .replace("-----BEGIN " + label + "-----", "")
                .replace("-----END " + label + "-----", "");
        return Base64.getMimeDecoder().decode(normalized);
    }

    private static String base64UrlUnsigned(byte[] value) {
        int offset = value.length > 1 && value[0] == 0 ? 1 : 0;
        return Base64.getUrlEncoder().withoutPadding().encodeToString(java.util.Arrays.copyOfRange(value, offset, value.length));
    }

    private static KeyFactory createFactory() {
        try { return KeyFactory.getInstance("RSA"); }
        catch (java.security.NoSuchAlgorithmException exception) { throw new ExceptionInInitializerError(exception); }
    }
}
