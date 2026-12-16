package com.base.demo_auth_module.modules.session.service.impl;

import com.base.demo_auth_module.modules.session.service.SessionManagementService;
import com.base.demo_auth_module.modules.session.dto.response.SessionResponse;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.session.entity.AuthSession;
import com.base.demo_auth_module.modules.session.repository.AuthSessionRepository;
import com.base.demo_auth_module.modules.session.repository.RefreshTokenRepository;
import com.base.demo_auth_module.modules.user.entity.User;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class SessionManagementServiceImpl implements SessionManagementService {
    private final AuthSessionRepository sessions;
    private final RefreshTokenRepository tokens;
    private final AuditLogRepository auditLogs;

    @Transactional(readOnly = true)
    public List<SessionResponse> list(UUID userId) {
        return sessions.findAllByUser_IdOrderByLastUsedAtDesc(userId).stream()
                .map(SessionResponse::from).toList();
    }

    @Transactional
    public void revoke(UUID userId, UUID sessionId, String reason) {
        AuthSession session = sessions.findByIdForUpdate(sessionId)
                .orElseThrow(() -> new AppException(ErrorCode.SESSION_NOT_FOUND));
        if (!session.getUser().getId().equals(userId)) throw new AppException(ErrorCode.SESSION_NOT_FOUND);
        revoke(session, reason);
    }

    @Transactional
    public void revokeAll(UUID userId) {
        revokeAll(userId, "USER_LOGOUT_ALL", null);
    }

    @Transactional
    public void revokeAll(UUID userId, String reason) {
        revokeAll(userId, reason, null);
    }

    @Transactional
    public void revokeAllExcept(UUID userId, UUID keepSessionId, String reason) {
        revokeAll(userId, reason, keepSessionId);
    }

    private void revokeAll(UUID userId, String reason, UUID keepSessionId) {
        for (AuthSession item : sessions.findAllByUser_IdOrderByLastUsedAtDesc(userId)) {
            if (item.getId().equals(keepSessionId)) continue;
            AuthSession session = sessions.findByIdForUpdate(item.getId()).orElse(null);
            if (session != null && !session.isRevoked()) revoke(session, reason);
        }
    }

    private void revoke(AuthSession session, String reason) {
        if (!session.isRevoked()) session.revoke(Instant.now(), reason);
        tokens.revokeSessionTokens(session.getId(), Instant.now());
        auditLogs.save(new AuditLog(session.getUser(), session.getUser().getEmail(),
                "AUTH_SESSION_REVOKED", "AUTH_SESSION", session.getId().toString(),
                "User session revoked", java.util.Map.of("reason", reason), Instant.now()));
    }

}
