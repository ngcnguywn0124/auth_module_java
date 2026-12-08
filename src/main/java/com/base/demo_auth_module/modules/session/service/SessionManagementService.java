package com.base.demo_auth_module.modules.session.service;

import com.base.demo_auth_module.modules.session.dto.response.SessionResponse;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface SessionManagementService {
    List<SessionResponse> list(UUID userId);
    void revoke(UUID userId, UUID sessionId, String reason);
    void revokeAll(UUID userId);
    void revokeAll(UUID userId, String reason);
    void revokeAllExcept(UUID userId, UUID keepSessionId, String reason);

}
