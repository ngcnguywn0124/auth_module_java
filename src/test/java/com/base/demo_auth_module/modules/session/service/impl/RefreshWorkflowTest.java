package com.base.demo_auth_module.modules.session.service.impl;

import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.auth.token.JwtService;
import com.base.demo_auth_module.modules.session.entity.AuthSession;
import com.base.demo_auth_module.modules.session.entity.RefreshToken;
import com.base.demo_auth_module.modules.session.repository.AuthSessionRepository;
import com.base.demo_auth_module.modules.session.repository.RefreshTokenRepository;
import com.base.demo_auth_module.modules.session.service.RefreshWorkflow;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.modules.user.repository.UserRepository;
import com.base.demo_auth_module.common.util.TokenSecrets;
import com.base.demo_auth_module.config.AuthProperties;
import com.base.demo_auth_module.config.JwtProperties;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class RefreshWorkflowTest {
    @Test
    void consumesOldTokenBeforeInsertingReplacementAndLinksFamilyThroughSession() {
        RefreshTokenRepository tokens = mock(RefreshTokenRepository.class);
        AuthSessionRepository sessions = mock(AuthSessionRepository.class);
        UserRepository users = mock(UserRepository.class);
        JwtService jwt = mock(JwtService.class);
        AuditLogRepository audit = mock(AuditLogRepository.class);

        Instant now = Instant.now();
        User user = new User("member@example.test", "encoded", "Member", "ACTIVE");
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        user.activate(now.minus(1, ChronoUnit.DAYS));
        AuthSession session = new AuthSession(user, "Browser", null, "WEB", null, "agent",
                now.minus(1, ChronoUnit.HOURS), now.plus(20, ChronoUnit.DAYS));
        UUID sessionId = UUID.randomUUID();
        ReflectionTestUtils.setField(session, "id", sessionId);
        String raw = TokenSecrets.generate();
        RefreshToken old = new RefreshToken(session, TokenSecrets.sha256(raw),
                now.minus(1, ChronoUnit.HOURS), now.plus(6, ChronoUnit.DAYS));

        when(tokens.findByHash(TokenSecrets.sha256(raw))).thenReturn(Optional.of(old));
        when(sessions.findByIdForUpdate(sessionId)).thenReturn(Optional.of(session));
        when(tokens.findByHashForUpdate(TokenSecrets.sha256(raw))).thenReturn(Optional.of(old));
        when(tokens.saveAndFlush(any(RefreshToken.class))).thenAnswer(invocation -> {
            assertNotNull(old.getConsumedAt(), "old token must be consumed before replacement insert");
            return invocation.getArgument(0);
        });
        when(users.findByIdWithRolesAndPermissions(user.getId())).thenReturn(Optional.of(user));
        when(jwt.createAccessToken(user, sessionId)).thenReturn("signed-access-token");

        RefreshWorkflowImpl workflow = new RefreshWorkflowImpl(tokens, sessions, users, jwt, audit,
                new JwtProperties(), new AuthProperties());
        var result = workflow.rotate(raw);

        assertTrue(result.isSuccessful());
        assertEquals("signed-access-token", result.accessToken());
        assertNotNull(old.getConsumedAt());
        assertNotNull(old.getReplacedBy());
        assertSame(session, old.getReplacedBy().getSession());
        verify(tokens).flush();
        verify(tokens).saveAndFlush(any(RefreshToken.class));
        verify(jwt).createAccessToken(user, sessionId);
    }

    @Test
    void reuseOfConsumedTokenRevokesItsSessionAndDoesNotIssueCredentials() {
        RefreshTokenRepository tokens = mock(RefreshTokenRepository.class);
        AuthSessionRepository sessions = mock(AuthSessionRepository.class);
        UserRepository users = mock(UserRepository.class);
        JwtService jwt = mock(JwtService.class);
        AuditLogRepository audit = mock(AuditLogRepository.class);

        Instant now = Instant.now();
        User user = new User("member@example.test", "encoded", "Member", "ACTIVE");
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        AuthSession session = new AuthSession(user, "Browser", null, "WEB", null, "agent",
                now.minus(1, ChronoUnit.HOURS), now.plus(20, ChronoUnit.DAYS));
        UUID sessionId = UUID.randomUUID();
        ReflectionTestUtils.setField(session, "id", sessionId);
        String raw = TokenSecrets.generate();
        RefreshToken old = new RefreshToken(session, TokenSecrets.sha256(raw),
                now.minus(2, ChronoUnit.HOURS), now.plus(5, ChronoUnit.DAYS));
        old.consume(now.minus(1, ChronoUnit.HOURS));

        when(tokens.findByHash(TokenSecrets.sha256(raw))).thenReturn(Optional.of(old));
        when(sessions.findByIdForUpdate(sessionId)).thenReturn(Optional.of(session));
        when(tokens.findByHashForUpdate(TokenSecrets.sha256(raw))).thenReturn(Optional.of(old));

        RefreshWorkflowImpl workflow = new RefreshWorkflowImpl(tokens, sessions, users, jwt, audit,
                new JwtProperties(), new AuthProperties());
        var result = workflow.rotate(raw);

        assertFalse(result.isSuccessful());
        assertEquals(RefreshWorkflow.RejectReason.REUSE_DETECTED, result.rejection());
        assertTrue(session.isRevoked());
        assertEquals("REFRESH_TOKEN_REUSE", session.getRevokeReason());
        verify(tokens).revokeSessionTokens(sessionId, session.getRevokedAt());
        verify(tokens, never()).saveAndFlush(any(RefreshToken.class));
        verify(jwt, never()).createAccessToken(any(User.class), any(UUID.class));
        verify(audit).save(any());
    }
}
