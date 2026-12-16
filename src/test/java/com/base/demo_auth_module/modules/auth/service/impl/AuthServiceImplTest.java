package com.base.demo_auth_module.modules.auth.service.impl;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import com.base.demo_auth_module.config.AuthProperties;
import com.base.demo_auth_module.modules.auth.dto.response.AuthTokensResponse;
import com.base.demo_auth_module.modules.auth.notification.EmailService;
import com.base.demo_auth_module.modules.auth.security.AuthUserDetailsService;
import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.auth.service.LoginAttemptWorkflow;
import com.base.demo_auth_module.modules.auth.service.PasswordChangeWorkflow;
import com.base.demo_auth_module.modules.auth.service.PasswordRehashWorkflow;
import com.base.demo_auth_module.modules.auth.service.PasswordResetWorkflow;
import com.base.demo_auth_module.modules.auth.service.RateLimitService;
import com.base.demo_auth_module.modules.auth.service.RegistrationWorkflow;
import com.base.demo_auth_module.modules.auth.token.JwtService;
import com.base.demo_auth_module.modules.rbac.entity.Permission;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.session.entity.AuthSession;
import com.base.demo_auth_module.modules.session.service.RefreshWorkflow;
import com.base.demo_auth_module.modules.session.service.SessionWorkflow;
import com.base.demo_auth_module.modules.user.entity.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.util.ReflectionTestUtils;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class AuthServiceImplTest {

    private RegistrationWorkflow registrationWorkflow;
    private EmailService emailService;
    private AuthenticationManager authenticationManager;
    private AuthUserDetailsService userDetailsService;
    private JwtService jwtService;
    private SessionWorkflow sessionWorkflow;
    private RefreshWorkflow refreshWorkflow;
    private RateLimitService rateLimits;
    private PasswordResetWorkflow passwordResetWorkflow;
    private PasswordChangeWorkflow passwordChangeWorkflow;
    private AuthProperties authProperties;
    private LoginAttemptWorkflow loginAttempts;
    private PasswordRehashWorkflow passwordRehashWorkflow;
    private AuthServiceImpl authService;

    @BeforeEach
    void setUp() {
        registrationWorkflow = mock(RegistrationWorkflow.class);
        emailService = mock(EmailService.class);
        authenticationManager = mock(AuthenticationManager.class);
        userDetailsService = mock(AuthUserDetailsService.class);
        jwtService = mock(JwtService.class);
        sessionWorkflow = mock(SessionWorkflow.class);
        refreshWorkflow = mock(RefreshWorkflow.class);
        rateLimits = mock(RateLimitService.class);
        passwordResetWorkflow = mock(PasswordResetWorkflow.class);
        passwordChangeWorkflow = mock(PasswordChangeWorkflow.class);
        authProperties = new AuthProperties();
        loginAttempts = mock(LoginAttemptWorkflow.class);
        passwordRehashWorkflow = mock(PasswordRehashWorkflow.class);
        authService = new AuthServiceImpl(
                registrationWorkflow, emailService, authenticationManager, userDetailsService,
                jwtService, sessionWorkflow, refreshWorkflow, rateLimits,
                passwordResetWorkflow, passwordChangeWorkflow, authProperties,
                loginAttempts, passwordRehashWorkflow);
        when(rateLimits.allow(anyString(), anyString(), anyInt(), any())).thenReturn(true);
    }

    @Test
    void loginAuthenticatesCreatesSessionAndReturnsAccountRolesAndPermissions() throws Exception {
        User user = new User("member@example.test", "argon2", "Member", "ACTIVE");
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        user.activate(Instant.now());
        Role role = new Role("ROLE_USER", "User", "Standard user");
        Permission perm = mock(Permission.class);
        when(perm.getCode()).thenReturn("profile:read");
        role.getPermissions().add(perm);
        user.addRole(role);
        CustomUserPrincipal principal = new CustomUserPrincipal(user);

        when(authenticationManager.authenticate(any()))
                .thenReturn(UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));

        AuthSession session = new AuthSession(user, "Chrome trên Windows", null, "WEB",
                InetAddress.getByName("127.0.0.1"), "Mozilla", Instant.now(), Instant.now().plusSeconds(3600));
        UUID sessionId = UUID.randomUUID();
        ReflectionTestUtils.setField(session, "id", sessionId);

        when(sessionWorkflow.create(eq(user), eq("WEB"), any(), eq("Mozilla")))
                .thenReturn(new SessionWorkflow.SessionCredentials(session, "raw-refresh"));
        when(jwtService.createAccessToken(user, sessionId)).thenReturn("jwt-access");
        when(jwtService.getAccessTokenExpiresInSeconds()).thenReturn(600L);

        AuthTokensResponse response = authService.login("member@example.test", "CorrectPassword1!",
                "WEB", "Mozilla", InetAddress.getByName("127.0.0.1"));

        assertEquals("jwt-access", response.accessToken());
        assertEquals("raw-refresh", response.refreshToken());
        assertEquals(sessionId, response.sessionId());
        assertEquals(List.of("ROLE_USER"), response.user().roles());
        assertEquals(List.of("profile:read"), response.user().permissions());
        verify(loginAttempts).unlockIfExpired("member@example.test");
        verify(loginAttempts).recordSuccess("member@example.test");
        verify(passwordRehashWorkflow).rehashIfNeeded(user.getId(), "CorrectPassword1!");
    }

    @Test
    void loginRecordsFailureOnBadCredentials() {
        when(authenticationManager.authenticate(any())).thenThrow(new BadCredentialsException("bad"));

        AppException ex = assertThrows(AppException.class,
                () -> authService.login("member@example.test", "WrongPass", "WEB", "Mozilla", null));

        assertEquals(ErrorCode.INVALID_CREDENTIALS, ex.getErrorCode());
        verify(loginAttempts).recordBadCredentials("member@example.test");
        verifyNoInteractions(sessionWorkflow);
    }

    @Test
    void refreshRejectsBlankTokenBeforeCallingWorkflow() {
        AppException ex = assertThrows(AppException.class, () -> authService.refresh("  "));
        assertEquals(ErrorCode.REFRESH_TOKEN_INVALID, ex.getErrorCode());
        verifyNoInteractions(refreshWorkflow);
    }
}
