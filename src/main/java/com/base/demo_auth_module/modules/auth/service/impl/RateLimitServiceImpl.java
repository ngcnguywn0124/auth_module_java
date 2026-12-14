package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.modules.auth.service.RateLimitService;


import com.base.demo_auth_module.config.RateLimitProperties;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.time.Duration;
import java.util.HexFormat;

@Service
public class RateLimitServiceImpl implements RateLimitService {
    private static final String UPSERT = """
            INSERT INTO auth_rate_limits (bucket, identity_hash, window_started_at, attempts)
            VALUES (:bucket, :identityHash, CURRENT_TIMESTAMP, 1)
            ON CONFLICT (bucket, identity_hash) DO UPDATE SET
              attempts = CASE
                WHEN auth_rate_limits.window_started_at <= CURRENT_TIMESTAMP - (:windowSeconds * INTERVAL '1 second') THEN 1
                ELSE LEAST(auth_rate_limits.attempts + 1, :limitCap)
              END,
              window_started_at = CASE
                WHEN auth_rate_limits.window_started_at <= CURRENT_TIMESTAMP - (:windowSeconds * INTERVAL '1 second') THEN CURRENT_TIMESTAMP
                ELSE auth_rate_limits.window_started_at
              END
            RETURNING attempts
            """;
    private final NamedParameterJdbcTemplate jdbc;
    private final byte[] pepper;

    public RateLimitServiceImpl(NamedParameterJdbcTemplate jdbc, RateLimitProperties properties) {
        this.jdbc = jdbc;
        this.pepper = properties.pepper().getBytes(StandardCharsets.UTF_8);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean allow(String bucket, String identity, int limit, Duration window) {
        String digest = digest(bucket, identity == null || identity.isBlank() ? "unknown" : identity);
        Integer attempts = jdbc.queryForObject(UPSERT, new MapSqlParameterSource()
                .addValue("bucket", bucket)
                .addValue("identityHash", digest)
                .addValue("windowSeconds", window.toSeconds())
                .addValue("limitCap", limit + 1), Integer.class);
        return attempts != null && attempts <= limit;
    }

    @Scheduled(fixedDelayString = "PT1H")
    public void removeExpiredBuckets() {
        jdbc.getJdbcTemplate().update("DELETE FROM auth_rate_limits WHERE window_started_at < CURRENT_TIMESTAMP - INTERVAL '48 hours'");
    }

    private String digest(String bucket, String value) {
        try {
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(pepper, "HmacSHA256"));
            return HexFormat.of().formatHex(hmac.doFinal((bucket + "\u0000" + value).getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException exception) {
            throw new IllegalStateException("HMAC-SHA-256 is unavailable", exception);
        }
    }
}
