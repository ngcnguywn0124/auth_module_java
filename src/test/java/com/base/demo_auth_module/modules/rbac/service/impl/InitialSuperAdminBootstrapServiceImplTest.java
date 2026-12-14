package com.base.demo_auth_module.modules.rbac.service.impl;

import com.base.demo_auth_module.modules.audit.entity.AuditLog;
import com.base.demo_auth_module.modules.audit.repository.AuditLogRepository;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.rbac.repository.RoleRepository;
import com.base.demo_auth_module.modules.rbac.service.InitialSuperAdminBootstrapService;
import com.base.demo_auth_module.modules.user.entity.User;
import com.base.demo_auth_module.modules.user.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class InitialSuperAdminBootstrapServiceImplTest {
    private RoleRepository roles;
    private UserRepository users;
    private PasswordEncoder passwords;
    private JdbcTemplate jdbc;
    private AuditLogRepository auditLogs;
    private InitialSuperAdminBootstrapServiceImpl service;
    private Role superAdminRole;

    @BeforeEach
    void setUp() {
        roles = mock(RoleRepository.class);
        users = mock(UserRepository.class);
        passwords = mock(PasswordEncoder.class);
        jdbc = mock(JdbcTemplate.class);
        auditLogs = mock(AuditLogRepository.class);
        service = new InitialSuperAdminBootstrapServiceImpl(roles, users, passwords, jdbc, auditLogs);
        superAdminRole = new Role("ROLE_SUPER_ADMIN", "Super Administrator", "System administration");
        ReflectionTestUtils.setField(superAdminRole, "id", UUID.randomUUID());
        ReflectionTestUtils.setField(superAdminRole, "system", true);
        when(roles.findByCodeForUpdate("ROLE_SUPER_ADMIN")).thenReturn(Optional.of(superAdminRole));
        when(jdbc.queryForObject(anyString(), eq(Boolean.class), any())).thenReturn(false);
        when(users.findByEmailForUpdate("owner@example.test")).thenReturn(Optional.empty());
        when(passwords.encode("Strong-Admin-Password9!")).thenReturn("argon2-encoded-password");
    }

    @Test
    void createsVerifiedAccountAssignsSystemRoleAndWritesAudit() {
        UUID userId = UUID.randomUUID();
        when(users.saveAndFlush(any(User.class))).thenAnswer(invocation -> {
            User saved = invocation.getArgument(0);
            ReflectionTestUtils.setField(saved, "id", userId);
            return saved;
        });

        var result = service.bootstrap("Owner@Example.Test", "Strong-Admin-Password9!", "Initial Owner");

        assertEquals(InitialSuperAdminBootstrapService.Outcome.CREATED, result);
        var captor = org.mockito.ArgumentCaptor.forClass(User.class);
        verify(users).saveAndFlush(captor.capture());
        User created = captor.getValue();
        assertEquals("owner@example.test", created.getEmail());
        assertEquals("ACTIVE", created.getStatus());
        assertNotNull(created.getEmailVerifiedAt());
        assertEquals("argon2-encoded-password", created.getPasswordHash());
        assertTrue(created.getRoles().contains(superAdminRole));
        verify(auditLogs).save(any(AuditLog.class));
    }

    @Test
    void isIdempotentForTheAlreadyBootstrappedAccount() {
        User existing = new User("owner@example.test", "hash", "Owner", "ACTIVE");
        existing.addRole(superAdminRole);
        when(users.findByEmailForUpdate("owner@example.test")).thenReturn(Optional.of(existing));
        when(jdbc.queryForObject(anyString(), eq(Boolean.class), any())).thenReturn(true);

        var result = service.bootstrap("owner@example.test", "Strong-Admin-Password9!", "Owner");

        assertEquals(InitialSuperAdminBootstrapService.Outcome.ALREADY_BOOTSTRAPPED, result);
        verify(users, never()).saveAndFlush(any());
        verify(auditLogs, never()).save(any());
    }
}
