package com.base.demo_auth_module.modules.session.service;

import com.base.demo_auth_module.modules.session.entity.AuthSession;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface SessionManagementService {
    List<SessionView> list(UUID userId);
    void revoke(UUID userId, UUID sessionId, String reason);
    void revokeAll(UUID userId);
    void revokeAll(UUID userId, String reason);
    void revokeAllExcept(UUID userId, UUID keepSessionId, String reason);

    record SessionView(UUID id, String name, String deviceType, String ipAddress,
                       String userAgent, Instant createdAt, Instant lastUsedAt,
                       Instant absoluteExpiresAt, Instant revokedAt, String revokeReason) {
        public static SessionView from(AuthSession session) {
            return new SessionView(session.getId(), session.getSessionName(), session.getDeviceType(),
                    session.getIpAddress() == null ? null : session.getIpAddress().getHostAddress(),
                    session.getUserAgent(), session.getCreatedAt(), session.getLastUsedAt(),
                    session.getAbsoluteExpiresAt(), session.getRevokedAt(), session.getRevokeReason());
        }
    }
}
