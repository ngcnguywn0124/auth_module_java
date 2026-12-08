package com.base.demo_auth_module.modules.session.dto.response;

import com.base.demo_auth_module.modules.session.entity.AuthSession;
import java.time.Instant;
import java.util.UUID;

public record SessionResponse(UUID id, String name, String deviceType, String ipAddress,
                              String userAgent, Instant createdAt, Instant lastUsedAt,
                              Instant absoluteExpiresAt, Instant revokedAt, String revokeReason) {
    public static SessionResponse from(AuthSession session) {
        return new SessionResponse(session.getId(), session.getSessionName(), session.getDeviceType(),
                session.getIpAddress() == null ? null : session.getIpAddress().getHostAddress(),
                session.getUserAgent(), session.getCreatedAt(), session.getLastUsedAt(),
                session.getAbsoluteExpiresAt(), session.getRevokedAt(), session.getRevokeReason());
    }
}
