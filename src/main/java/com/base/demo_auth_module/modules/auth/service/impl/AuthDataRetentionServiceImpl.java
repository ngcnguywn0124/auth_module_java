package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.modules.auth.service.AuthDataRetentionService;


import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
public class AuthDataRetentionServiceImpl implements AuthDataRetentionService {
    private static final Logger log = LoggerFactory.getLogger(AuthDataRetentionServiceImpl.class);
    private static final String DELETE_OLD_VERIFICATIONS = """
            WITH expired AS (
              SELECT id FROM user_verifications
              WHERE (expires_at < CURRENT_TIMESTAMP - INTERVAL '30 days'
                     OR used_at < CURRENT_TIMESTAMP - INTERVAL '30 days')
              ORDER BY created_at
              LIMIT 1000
              FOR UPDATE SKIP LOCKED
            )
            DELETE FROM user_verifications v USING expired e WHERE v.id = e.id
            """;
    private static final String DELETE_OLD_SESSIONS = """
            WITH expired AS (
              SELECT id FROM auth_sessions
              WHERE (absolute_expires_at < CURRENT_TIMESTAMP - INTERVAL '90 days'
                     OR revoked_at < CURRENT_TIMESTAMP - INTERVAL '90 days')
              ORDER BY created_at
              LIMIT 500
              FOR UPDATE SKIP LOCKED
            )
            DELETE FROM auth_sessions s USING expired e WHERE s.id = e.id
            """;

    private final JdbcTemplate jdbc;
    public AuthDataRetentionServiceImpl(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @Scheduled(initialDelay = 300_000, fixedDelay = 86_400_000)
    @Transactional
    @Override
    public void purgeExpiredAuthData() {
        int verifications = deleteBatches(DELETE_OLD_VERIFICATIONS, 10);
        int sessions = deleteBatches(DELETE_OLD_SESSIONS, 10);
        if (verifications > 0 || sessions > 0) {
            log.info("Auth retention cleanup completed: verificationRows={}, sessionRows={}", verifications, sessions);
        }
    }

    private int deleteBatches(String sql, int maxBatches) {
        int total = 0;
        for (int i = 0; i < maxBatches; i++) {
            int deleted = jdbc.update(sql);
            total += deleted;
            if (deleted == 0) break;
        }
        return total;
    }
}
