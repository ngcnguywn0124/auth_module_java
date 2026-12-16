package com.base.demo_auth_module.modules.session.service.impl;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.session.entity.AuthSession;
import com.base.demo_auth_module.modules.session.repository.AuthSessionRepository;
import com.base.demo_auth_module.modules.session.repository.RefreshTokenRepository;
import com.base.demo_auth_module.modules.user.entity.User;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SessionManagementServiceImplTest {

    @Test
    void revokeThrowsSessionNotFoundForMissingOrForeignSession() {
        AuthSessionRepository sessions = mock(AuthSessionRepository.class);
        RefreshTokenRepository tokens = mock(RefreshTokenRepository.class);
        AuditLogRepository auditLogs = mock(AuditLogRepository.class);
        SessionManagementServiceImpl service = new SessionManagementServiceImpl(sessions, tokens, auditLogs);

        UUID ownerId = UUID.randomUUID();
        UUID otherUserId = UUID.randomUUID();
        UUID missingSessionId = UUID.randomUUID();

        when(sessions.findByIdForUpdate(missingSessionId)).thenReturn(Optional.empty());
        AppException missing = assertThrows(AppException.class,
                () -> service.revoke(ownerId, missingSessionId, "USER_REVOKED"));
        assertEquals(ErrorCode.SESSION_NOT_FOUND, missing.getErrorCode());

        User owner = new User("owner@example.test", "hash", "Owner", "ACTIVE");
        ReflectionTestUtils.setField(owner, "id", ownerId);
        AuthSession foreignSession = new AuthSession(owner, "Chrome", null, "WEB", null, "UA",
                Instant.now(), Instant.now().plusSeconds(3600));
        UUID foreignSessionId = UUID.randomUUID();
        ReflectionTestUtils.setField(foreignSession, "id", foreignSessionId);
        when(sessions.findByIdForUpdate(foreignSessionId)).thenReturn(Optional.of(foreignSession));

        AppException foreign = assertThrows(AppException.class,
                () -> service.revoke(otherUserId, foreignSessionId, "USER_REVOKED"));
        assertEquals(ErrorCode.SESSION_NOT_FOUND, foreign.getErrorCode());
    }

    @Test
    void revokeAllExceptKeepsCurrentSessionAndRevokesOthers() {
        AuthSessionRepository sessions = mock(AuthSessionRepository.class);
        RefreshTokenRepository tokens = mock(RefreshTokenRepository.class);
        AuditLogRepository auditLogs = mock(AuditLogRepository.class);
        SessionManagementServiceImpl service = new SessionManagementServiceImpl(sessions, tokens, auditLogs);

        UUID userId = UUID.randomUUID();
        User user = new User("user@example.test", "hash", "User", "ACTIVE");
        ReflectionTestUtils.setField(user, "id", userId);

        AuthSession current = new AuthSession(user, "Current", null, "WEB", null, "UA",
                Instant.now(), Instant.now().plusSeconds(3600));
        UUID currentId = UUID.randomUUID();
        ReflectionTestUtils.setField(current, "id", currentId);

        AuthSession other = new AuthSession(user, "Other", null, "ANDROID", null, "UA",
                Instant.now(), Instant.now().plusSeconds(3600));
        UUID otherId = UUID.randomUUID();
        ReflectionTestUtils.setField(other, "id", otherId);

        when(sessions.findAllByUser_IdOrderByLastUsedAtDesc(userId)).thenReturn(List.of(current, other));
        when(sessions.findByIdForUpdate(otherId)).thenReturn(Optional.of(other));

        service.revokeAllExcept(userId, currentId, "PASSWORD_CHANGED");

        assertFalse(current.isRevoked());
        assertTrue(other.isRevoked());
        assertEquals("PASSWORD_CHANGED", other.getRevokeReason());
        verify(tokens).revokeSessionTokens(eq(otherId), any(Instant.class));
        verify(auditLogs).save(any());
    }
}
