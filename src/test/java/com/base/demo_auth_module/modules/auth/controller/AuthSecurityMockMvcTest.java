package com.base.demo_auth_module.modules.auth.controller;

import com.base.demo_auth_module.common.exception.GlobalExceptionHandler;
import com.base.demo_auth_module.common.security.RestAccessDeniedHandler;
import com.base.demo_auth_module.common.security.RestAuthenticationEntryPoint;
import com.base.demo_auth_module.common.security.TraceIdFilter;
import com.base.demo_auth_module.config.SecurityConfig;
import com.base.demo_auth_module.modules.auth.dto.response.AccountResponse;
import com.base.demo_auth_module.modules.auth.dto.response.AuthTokensResponse;
import com.base.demo_auth_module.modules.auth.security.AuthUserDetailsService;
import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.auth.security.JwtAuthenticationFilter;
import com.base.demo_auth_module.modules.auth.service.AuthService;
import com.base.demo_auth_module.modules.auth.token.impl.JwtServiceImpl;
import com.base.demo_auth_module.modules.rbac.controller.RbacController;
import com.base.demo_auth_module.modules.rbac.entity.Permission;
import com.base.demo_auth_module.modules.rbac.entity.Role;
import com.base.demo_auth_module.modules.rbac.service.RbacService;
import com.base.demo_auth_module.modules.rbac.service.RoleAdministrationService;
import com.base.demo_auth_module.modules.session.repository.AuthSessionRepository;
import com.base.demo_auth_module.modules.session.service.SessionManagementService;
import com.base.demo_auth_module.modules.user.entity.User;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(controllers = {AuthController.class, RbacController.class, JwksController.class})
@Import({
        SecurityConfig.class,
        JwtAuthenticationFilter.class,
        JwtServiceImpl.class,
        RestAuthenticationEntryPoint.class,
        RestAccessDeniedHandler.class,
        TraceIdFilter.class,
        GlobalExceptionHandler.class
})
class AuthSecurityMockMvcTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JwtServiceImpl jwtService;

    @MockitoBean
    private AuthService authService;

    @MockitoBean
    private SessionManagementService sessionManagementService;

    @MockitoBean
    private RbacService rbacService;

    @MockitoBean
    private RoleAdministrationService roleAdministrationService;

    @MockitoBean
    private AuthUserDetailsService userDetailsService;

    @MockitoBean
    private AuthSessionRepository sessionRepository;

    @MockitoBean
    private PasswordEncoder passwordEncoder;

    @DynamicPropertySource
    static void registerProperties(DynamicPropertyRegistry registry) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        registry.add("app.jwt.private-key-pem", () -> pem("PRIVATE KEY", pair.getPrivate().getEncoded()));
        registry.add("app.jwt.public-key-pem", () -> pem("PUBLIC KEY", pair.getPublic().getEncoded()));
        registry.add("app.jwt.key-id", () -> "test-key-1");
        registry.add("app.jwt.issuer", () -> "https://auth.example.test");
        registry.add("app.jwt.audience", () -> "demo-auth-api");
        registry.add("app.auth.secure-cookies", () -> "false");
        registry.add("app.cors.allowed-origins", () -> "https://app.example.test");
        registry.add("app.rate-limit.pepper", () -> "test-rate-limit-pepper-at-least-32-chars");
        registry.add("app.verification.hmac-key", () -> "test-verification-hmac-at-least-32-chars");
    }

    @Test
    void jwksIsPublicAndDoesNotExposePrivateKey() throws Exception {
        mockMvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kid").value("test-key-1"))
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].d").doesNotExist());
    }

    @Test
    void unauthenticatedAndMalformedBearerRequestsReturn401Envelope() throws Exception {
        mockMvc.perform(get("/api/v1/auth/me").header(TraceIdFilter.HEADER_NAME, "trace-401-test"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(TraceIdFilter.HEADER_NAME, "trace-401-test"))
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"))
                .andExpect(jsonPath("$.traceId").value("trace-401-test"));

        String hs256Token = Jwts.builder()
                .subject(UUID.randomUUID().toString())
                .issuer("https://auth.example.test")
                .audience().add("demo-auth-api").and()
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(60)))
                .id(UUID.randomUUID().toString())
                .claim("sid", UUID.randomUUID().toString())
                .signWith(Keys.hmacShaKeyFor(new byte[32]), Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/api/v1/auth/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + hs256Token))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void revokedSessionTokenIsRejectedWith401() throws Exception {
        User user = activeUser("ROLE_USER", "profile:read");
        UUID sessionId = UUID.randomUUID();
        String token = jwtService.createAccessToken(user, sessionId);

        CustomUserPrincipal principal = new CustomUserPrincipal(user);
        when(userDetailsService.loadUserById(user.getId())).thenReturn(principal);
        when(sessionRepository.isActiveForUser(eq(sessionId), eq(user.getId()), any())).thenReturn(false);

        mockMvc.perform(get("/api/v1/auth/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void rbacEnforcesAuthoritiesAndRoleCodePattern() throws Exception {
        User normalUser = activeUser("ROLE_USER", "profile:read");
        UUID userSessionId = UUID.randomUUID();
        String userToken = jwtService.createAccessToken(normalUser, userSessionId);

        CustomUserPrincipal userPrincipal = new CustomUserPrincipal(normalUser);
        when(userDetailsService.loadUserById(normalUser.getId())).thenReturn(userPrincipal);
        when(sessionRepository.isActiveForUser(eq(userSessionId), eq(normalUser.getId()), any())).thenReturn(true);
        when(authService.account(any())).thenReturn(new AccountResponse(
                normalUser.getId(), normalUser.getEmail(), normalUser.getFullName(),
                List.of("ROLE_USER"), List.of("profile:read")));

        mockMvc.perform(get("/api/v1/auth/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken)
                        .header(TraceIdFilter.HEADER_NAME, "trace-ok-1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.traceId").value("trace-ok-1"))
                .andExpect(jsonPath("$.data.roles[0]").value("ROLE_USER"))
                .andExpect(jsonPath("$.data.permissions[0]").value("profile:read"));

        mockMvc.perform(get("/api/v1/roles").header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"));

        User adminUser = activeUser("ROLE_ADMIN", "role:create", "role:read");
        UUID adminSessionId = UUID.randomUUID();
        String adminToken = jwtService.createAccessToken(adminUser, adminSessionId);
        CustomUserPrincipal adminPrincipal = new CustomUserPrincipal(adminUser);
        when(userDetailsService.loadUserById(adminUser.getId())).thenReturn(adminPrincipal);
        when(sessionRepository.isActiveForUser(eq(adminSessionId), eq(adminUser.getId()), any())).thenReturn(true);

        mockMvc.perform(post("/api/v1/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"MISSING_PREFIX\",\"name\":\"Invalid\",\"permissionCodes\":[]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
    }

    @Test
    void webLoginSetsCookiesWithoutExposingRefreshTokenAndRefreshRequiresCsrf() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        AccountResponse account = new AccountResponse(userId, "user@example.test", "User",
                List.of("ROLE_USER"), List.of("profile:read"));
        when(authService.login(eq("user@example.test"), eq("StrongPass1!"), eq("WEB"), any(), any()))
                .thenReturn(new AuthTokensResponse("access.jwt.token", 600, "secret-refresh-token", sessionId, account));

        MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"user@example.test\",\"password\":\"StrongPass1!\"}"))
                .andExpect(status().isOk())
                .andExpect(header().stringValues(HttpHeaders.SET_COOKIE,
                        hasItem(containsString("auth_refresh=secret-refresh-token"))))
                .andExpect(header().stringValues(HttpHeaders.SET_COOKIE,
                        hasItem(containsString("HttpOnly"))))
                .andExpect(header().stringValues(HttpHeaders.SET_COOKIE,
                        hasItem(containsString("SameSite=Lax"))))
                .andExpect(header().stringValues(HttpHeaders.SET_COOKIE,
                        hasItem(containsString("Path=/api/v1/auth"))))
                .andExpect(jsonPath("$.data.accessToken").value("access.jwt.token"))
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist())
                .andExpect(jsonPath("$.data.csrfToken").isNotEmpty())
                .andReturn();

        String body = loginResult.getResponse().getContentAsString();
        String csrf = com.jayway.jsonpath.JsonPath.read(body, "$.data.csrfToken");

        // Missing CSRF header -> 403
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie("auth_refresh", "secret-refresh-token"), new Cookie("auth_csrf", csrf)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"));
        verify(authService, never()).refresh(any());

        // Matching CSRF but missing refresh cookie -> 401 REFRESH_TOKEN_INVALID without hitting authService.refresh
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie("auth_csrf", csrf))
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("REFRESH_TOKEN_INVALID"));
        verify(authService, never()).refresh(any());

        when(authService.refresh("secret-refresh-token"))
                .thenReturn(new AuthTokensResponse("next.jwt.token", 600, "next-refresh-token", sessionId, account));

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .cookie(new Cookie("auth_refresh", "secret-refresh-token"), new Cookie("auth_csrf", csrf))
                        .header("X-CSRF-Token", csrf))
                .andExpect(status().isOk())
                .andExpect(header().stringValues(HttpHeaders.SET_COOKIE,
                        hasItem(containsString("auth_refresh=next-refresh-token"))))
                .andExpect(jsonPath("$.data.accessToken").value("next.jwt.token"))
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist());
    }

    @Test
    void mobileLoginReturnsRefreshTokenInJsonBody() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        AccountResponse account = new AccountResponse(userId, "mobile@example.test", "Mobile",
                List.of("ROLE_USER"), List.of("profile:read"));
        when(authService.login(eq("mobile@example.test"), eq("StrongPass1!"), eq("ANDROID"), any(), any()))
                .thenReturn(new AuthTokensResponse("mobile.jwt", 600, "mobile-refresh-token", sessionId, account));

        mockMvc.perform(post("/api/v1/auth/mobile/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"mobile@example.test\",\"password\":\"StrongPass1!\",\"deviceType\":\"ANDROID\"}"))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist(HttpHeaders.SET_COOKIE))
                .andExpect(jsonPath("$.data.accessToken").value("mobile.jwt"))
                .andExpect(jsonPath("$.data.refreshToken").value("mobile-refresh-token"))
                .andExpect(jsonPath("$.data.sessionId").value(sessionId.toString()));
    }

    private static User activeUser(String roleCode, String... permissionCodes) {
        User user = new User("person@example.test", "hash", "Person", "ACTIVE");
        ReflectionTestUtils.setField(user, "id", UUID.randomUUID());
        user.activate(Instant.now());
        Role role = new Role(roleCode, roleCode, roleCode);
        ReflectionTestUtils.setField(role, "id", UUID.randomUUID());
        ReflectionTestUtils.setField(role, "system", true);
        for (String code : permissionCodes) {
            Permission permission = mock(Permission.class);
            when(permission.getCode()).thenReturn(code);
            role.getPermissions().add(permission);
        }
        user.addRole(role);
        return user;
    }

    private static String pem(String label, byte[] data) {
        return "-----BEGIN " + label + "-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(data)
                + "\n-----END " + label + "-----";
    }
}
