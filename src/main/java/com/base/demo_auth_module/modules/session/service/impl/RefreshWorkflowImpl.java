package com.base.demo_auth_module.modules.session.service.impl;

import com.base.demo_auth_module.modules.session.service.RefreshWorkflow;
import com.base.demo_auth_module.modules.session.service.SessionWorkflow;
import com.base.demo_auth_module.config.AuthProperties;
import com.base.demo_auth_module.config.JwtProperties;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.auth.token.JwtService;
import com.base.demo_auth_module.modules.session.entity.AuthSession;
import com.base.demo_auth_module.modules.session.entity.RefreshToken;
import com.base.demo_auth_module.modules.session.repository.AuthSessionRepository;
import com.base.demo_auth_module.modules.session.repository.RefreshTokenRepository;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.common.util.TokenSecrets;
import com.base.demo_auth_module.modules.user.repository.UserRepository;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
public class RefreshWorkflowImpl implements RefreshWorkflow {
    private final RefreshTokenRepository tokens;
    private final AuthSessionRepository sessions;
    private final UserRepository users;
    private final JwtService jwtService;
    private final AuditLogRepository auditLogs;
    private final JwtProperties jwtProperties;
    private final AuthProperties authProperties;

    public RefreshWorkflowImpl(RefreshTokenRepository tokens, AuthSessionRepository sessions,
                           UserRepository users, JwtService jwtService, AuditLogRepository auditLogs,
                           JwtProperties jwtProperties, AuthProperties authProperties) {
        this.tokens = tokens;
        this.sessions = sessions;
        this.users = users;
        this.jwtService = jwtService;
        this.auditLogs = auditLogs;
        this.jwtProperties = jwtProperties;
        this.authProperties = authProperties;
    }

    @Transactional
    public Rotation rotate(String rawToken) {
        Instant now = Instant.now();
        String digest = TokenSecrets.sha256(rawToken);
        RefreshToken candidate = tokens.findByHash(digest).orElse(null);
        if (candidate == null) return Rotation.rejected(RejectReason.INVALID);
        AuthSession session = sessions.findByIdForUpdate(candidate.getSession().getId()).orElse(null);
        if (session == null) return Rotation.rejected(RejectReason.INVALID);
        RefreshToken old = tokens.findByHashForUpdate(digest).orElse(null);
        if (old == null) return Rotation.rejected(RejectReason.INVALID);

        if (old.getConsumedAt() != null) {
            session.revoke(now, "REFRESH_TOKEN_REUSE");
            tokens.revokeSessionTokens(session.getId(), now);
            auditLogs.save(new AuditLog(session.getUser(), session.getUser().getEmail(),
                    "AUTH_REFRESH_REUSE_DETECTED", "AUTH_SESSION", session.getId().toString(),
                    "Consumed refresh token was presented again; session and token family revoked",
                    java.util.Map.of("sessionId", session.getId().toString()), now));
            return Rotation.rejected(RejectReason.REUSE_DETECTED);
        }
        if (old.getRevokedAt() != null || session.isRevoked()) return Rotation.rejected(RejectReason.REVOKED);
        if (!old.getExpiresAt().isAfter(now)) return Rotation.rejected(RejectReason.EXPIRED);
        if (!session.getAbsoluteExpiresAt().isAfter(now)) {
            session.revoke(now, "ABSOLUTE_EXPIRY");
            tokens.revokeSessionTokens(session.getId(), now);
            return Rotation.rejected(RejectReason.EXPIRED);
        }
        if (!session.getLastUsedAt().plus(authProperties.getSessionIdleTimeout()).isAfter(now)) {
            session.revoke(now, "IDLE_TIMEOUT");
            tokens.revokeSessionTokens(session.getId(), now);
            return Rotation.rejected(RejectReason.EXPIRED);
        }
        if (!"ACTIVE".equals(session.getUser().getStatus()) || session.getUser().getEmailVerifiedAt() == null) {
            session.revoke(now, "ACCOUNT_INACTIVE");
            tokens.revokeSessionTokens(session.getId(), now);
            return Rotation.rejected(RejectReason.REVOKED);
        }

        String nextRaw = TokenSecrets.generate();
        old.consume(now);
        // Free the per-session active-token slot before inserting its replacement.
        // Both writes remain in this transaction, so an insert failure restores the old token.
        tokens.flush();
        RefreshToken next = tokens.saveAndFlush(new RefreshToken(session, TokenSecrets.sha256(nextRaw), now,
                SessionWorkflow.min(now.plus(jwtProperties.getRefreshTokenExpiration()), session.getAbsoluteExpiresAt())));
        old.linkReplacement(next);
        session.markUsed(now);
        User user = users.findByIdWithRolesAndPermissions(session.getUser().getId()).orElseThrow();
        String access = jwtService.createAccessToken(user, session.getId());
        return Rotation.success(session, nextRaw, access);
    }

    @Transactional
    public boolean revoke(String rawToken, String reason) {
        String digest = TokenSecrets.sha256(rawToken);
        RefreshToken candidate = tokens.findByHash(digest).orElse(null);
        if (candidate == null) return false;
        AuthSession session = sessions.findByIdForUpdate(candidate.getSession().getId()).orElse(null);
        if (session == null) return false;
        RefreshToken token = tokens.findByHashForUpdate(digest).orElse(null);
        if (token == null) return false;
        if (!session.isRevoked()) session.revoke(Instant.now(), reason);
        tokens.revokeSessionTokens(session.getId(), Instant.now());
        auditLogs.save(new AuditLog(session.getUser(), session.getUser().getEmail(),
                "AUTH_SESSION_REVOKED", "AUTH_SESSION", session.getId().toString(),
                "Session revoked using its refresh credential", java.util.Map.of("reason", reason), Instant.now()));
        return true;
    }

}
