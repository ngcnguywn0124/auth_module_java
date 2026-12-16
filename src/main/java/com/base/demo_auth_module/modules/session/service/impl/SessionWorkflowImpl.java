package com.base.demo_auth_module.modules.session.service.impl;

import com.base.demo_auth_module.modules.session.service.SessionWorkflow;
import com.base.demo_auth_module.modules.session.service.UserAgentDisplayNameService;
import com.base.demo_auth_module.config.AuthProperties;
import com.base.demo_auth_module.config.JwtProperties;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.session.entity.AuthSession;
import com.base.demo_auth_module.modules.session.entity.RefreshToken;
import com.base.demo_auth_module.modules.session.repository.AuthSessionRepository;
import com.base.demo_auth_module.modules.session.repository.RefreshTokenRepository;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.common.util.TokenSecrets;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;
import java.time.Instant;
import java.util.Map;

@Service
public class SessionWorkflowImpl implements SessionWorkflow {
    private final AuthSessionRepository sessions;
    private final RefreshTokenRepository tokens;
    private final JwtProperties jwtProperties;
    private final AuthProperties authProperties;
    private final UserAgentDisplayNameService userAgentDisplayNameService;
    private final AuditLogRepository auditLogs;

    public SessionWorkflowImpl(AuthSessionRepository sessions, RefreshTokenRepository tokens,
                               JwtProperties jwtProperties,
                               AuthProperties authProperties,
                               UserAgentDisplayNameService userAgentDisplayNameService,
                               AuditLogRepository auditLogs) {
        this.sessions = sessions;
        this.tokens = tokens;
        this.jwtProperties = jwtProperties;
        this.authProperties = authProperties;
        this.userAgentDisplayNameService = userAgentDisplayNameService;
        this.auditLogs = auditLogs;
    }

    @Transactional
    public SessionCredentials create(User user, String deviceType,
                                     InetAddress remoteAddress, String userAgent) {
        Instant now = Instant.now();
        String friendlyName = userAgentDisplayNameService.displayName(userAgent);
        String normalizedDeviceType = normalizeDeviceType(deviceType);
        AuthSession session = sessions.save(new AuthSession(user, friendlyName, null,
                normalizedDeviceType, remoteAddress, truncate(userAgent, 2000), now,
                now.plus(authProperties.getSessionAbsoluteLifetime())));
        String raw = TokenSecrets.generate();
        tokens.save(new RefreshToken(session, TokenSecrets.sha256(raw), now,
                min(now.plus(jwtProperties.getRefreshTokenExpiration()), session.getAbsoluteExpiresAt())));
        auditLogs.save(new AuditLog(user, user.getEmail(), "AUTH_LOGIN_SUCCESS",
                "AUTH_SESSION", session.getId().toString(), "User login succeeded",
                Map.of("deviceType", normalizedDeviceType), now));
        return new SessionCredentials(session, raw);
    }

    static Instant min(Instant left, Instant right) { return left.isBefore(right) ? left : right; }
    private static String normalizeDeviceType(String type) {
        if (type == null) return "OTHER";
        return switch (type.toUpperCase(java.util.Locale.ROOT)) {
            case "WEB", "IOS", "ANDROID", "DESKTOP", "OTHER" -> type.toUpperCase(java.util.Locale.ROOT);
            default -> "OTHER";
        };
    }
    private static String truncate(String value, int max) {
        if (value == null) return null;
        return value.length() <= max ? value : value.substring(0, max);
    }
}
