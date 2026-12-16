package com.base.demo_auth_module.modules.auth.controller;

import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.session.service.SessionManagementService;
import com.base.demo_auth_module.modules.auth.dto.request.*;
import com.base.demo_auth_module.modules.auth.dto.response.AccountResponse;
import com.base.demo_auth_module.modules.auth.dto.response.AuthTokensResponse;
import com.base.demo_auth_module.modules.auth.dto.response.MessageResponse;
import com.base.demo_auth_module.modules.auth.dto.response.WebLoginResponse;
import com.base.demo_auth_module.modules.session.dto.response.SessionResponse;

import com.base.demo_auth_module.common.exception.AppException;
import com.base.demo_auth_module.common.exception.ErrorCode;
import com.base.demo_auth_module.common.response.ApiResponse;
import com.base.demo_auth_module.config.AuthProperties;
import com.base.demo_auth_module.config.JwtProperties;
import com.base.demo_auth_module.modules.auth.service.AuthService;
import jakarta.validation.Valid;

import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.PathVariable;
import jakarta.servlet.http.HttpServletRequest;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

@RestController
@RequestMapping("${api.prefix:/api/v1}/auth")
@RequiredArgsConstructor
public class AuthController {
    private final AuthService authService;
    private final AuthProperties authProperties;
    private final JwtProperties jwtProperties;
    private final SessionManagementService sessionManagementService;
    private static final SecureRandom RANDOM = new SecureRandom();

    @PostMapping("/register")
    public ResponseEntity<ApiResponse<MessageResponse>> register(@Valid @RequestBody RegisterRequest request,
                                         HttpServletRequest servletRequest) {
        authService.register(request.email(), request.password(), request.fullName(), servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(ApiResponse.ok(
                "If the address can be registered, verification instructions will be sent.",
                new MessageResponse("Check your email for verification instructions.")));
    }

    @PostMapping("/verify-email")
    public ResponseEntity<ApiResponse<MessageResponse>> verifyEmail(@Valid @RequestBody VerifyEmailRequest request,
                                            HttpServletRequest servletRequest) {
        authService.verifyEmail(request.email(), request.code(), servletRequest.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Email verified.", new MessageResponse("Your account is active.")));
    }

    @PostMapping("/resend-verification")
    public ResponseEntity<ApiResponse<MessageResponse>> resendVerification(@Valid @RequestBody ResendVerificationRequest request,
                                                    HttpServletRequest servletRequest) {
        authService.resendVerification(request.email(), servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(ApiResponse.ok(
                "If verification is pending, instructions will be sent.",
                new MessageResponse("If verification is pending, instructions will be sent.")));
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<ApiResponse<MessageResponse>> forgotPassword(@Valid @RequestBody ForgotPasswordRequest request,
                                                HttpServletRequest servletRequest) {
        authService.requestPasswordReset(request.email(), servletRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(ApiResponse.ok(
                "If the account is eligible, reset instructions will be sent.",
                new MessageResponse("If the account is eligible, reset instructions will be sent.")));
    }

    @PostMapping("/reset-password")
    public ResponseEntity<ApiResponse<MessageResponse>> resetPassword(@Valid @RequestBody ResetPasswordRequest request,
                                               HttpServletRequest servletRequest) {
        authService.resetPassword(request.email(), request.code(), request.newPassword(), servletRequest.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok(new MessageResponse("Password changed. Sign in again.")));
    }

    @PostMapping("/change-password")
    @SecurityRequirement(name = "bearerAuth")
    public ResponseEntity<ApiResponse<MessageResponse>> changePassword(@AuthenticationPrincipal CustomUserPrincipal principal,
                                                @Valid @RequestBody ChangePasswordRequest request,
                                                HttpServletRequest servletRequest) {
        authService.changePassword(principal, request.currentPassword(), request.newPassword(),
                servletRequest.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok(new MessageResponse("Password changed. Other sessions have been signed out.")));
    }

    @PostMapping("/login")
    public ResponseEntity<ApiResponse<WebLoginResponse>> login(@Valid @RequestBody LoginRequest request,
                                                               HttpServletRequest servletRequest) {
        AuthTokensResponse result = authService.login(request.email(), request.password(),
                "WEB", servletRequest.getHeader("User-Agent"), remoteAddress(servletRequest));
        String csrf = csrfToken();
        return ResponseEntity.ok()
                .header("Set-Cookie", refreshCookie(result.refreshToken()).toString())
                .header("Set-Cookie", csrfCookie(csrf).toString())
                .body(ApiResponse.ok(new WebLoginResponse(result.accessToken(), result.expiresIn(), result.user(), csrf)));
    }

    @PostMapping("/mobile/login")
    public ResponseEntity<ApiResponse<AuthTokensResponse>> mobileLogin(@Valid @RequestBody LoginRequest request,
                                                            HttpServletRequest servletRequest) {
        return ResponseEntity.ok(ApiResponse.ok(authService.login(request.email(), request.password(),
                request.deviceType(), servletRequest.getHeader("User-Agent"), remoteAddress(servletRequest))));
    }

    @PostMapping("/refresh")
    public ResponseEntity<ApiResponse<WebLoginResponse>> webRefresh(
            @CookieValue(name = "auth_refresh", required = false) String refreshToken,
            @CookieValue(name = "auth_csrf", required = false) String csrfCookie,
            @RequestHeader(name = "X-CSRF-Token", required = false) String csrfHeader) {
        verifyCsrf(csrfCookie, csrfHeader);
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new AppException(ErrorCode.REFRESH_TOKEN_INVALID);
        }
        AuthTokensResponse result = authService.refresh(refreshToken);
        String nextCsrf = csrfToken();
        return ResponseEntity.ok()
                .header("Set-Cookie", refreshCookie(result.refreshToken()).toString())
                .header("Set-Cookie", csrfCookie(nextCsrf).toString())
                .body(ApiResponse.ok(new WebLoginResponse(result.accessToken(), result.expiresIn(), result.user(), nextCsrf)));
    }

    @PostMapping("/mobile/refresh")
    public ResponseEntity<ApiResponse<AuthTokensResponse>> mobileRefresh(@Valid @RequestBody RefreshRequest request) {
        return ResponseEntity.ok(ApiResponse.ok(authService.refresh(request.refreshToken())));
    }

    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<MessageResponse>> webLogout(
            @CookieValue(name = "auth_refresh", required = false) String refreshToken,
            @CookieValue(name = "auth_csrf", required = false) String csrfCookie,
            @RequestHeader(name = "X-CSRF-Token", required = false) String csrfHeader) {
        verifyCsrf(csrfCookie, csrfHeader);
        authService.logout(refreshToken);
        return ResponseEntity.ok().header("Set-Cookie", expiredCookie("auth_refresh", true).toString())
                .header("Set-Cookie", expiredCookie("auth_csrf", false).toString())
                .body(ApiResponse.ok(new MessageResponse("Logged out.")));
    }

    @PostMapping("/mobile/logout")
    public ResponseEntity<ApiResponse<MessageResponse>> mobileLogout(@Valid @RequestBody RefreshRequest request) {
        authService.logout(request.refreshToken());
        return ResponseEntity.ok(ApiResponse.ok(new MessageResponse("Logged out.")));
    }

    @GetMapping("/me")
    @SecurityRequirement(name = "bearerAuth")
    public ResponseEntity<ApiResponse<AccountResponse>> me(@AuthenticationPrincipal CustomUserPrincipal principal) {
        return ResponseEntity.ok(ApiResponse.ok(authService.account(principal)));
    }

    @GetMapping("/sessions")
    @SecurityRequirement(name = "bearerAuth")
    public ResponseEntity<ApiResponse<java.util.List<SessionResponse>>> sessions(
            @AuthenticationPrincipal CustomUserPrincipal principal) {
        return ResponseEntity.ok(ApiResponse.ok(sessionManagementService.list(principal.getId())));
    }

    @DeleteMapping("/sessions/{sessionId}")
    @SecurityRequirement(name = "bearerAuth")
    public ResponseEntity<ApiResponse<MessageResponse>> revokeSession(@AuthenticationPrincipal CustomUserPrincipal principal,
                                               @PathVariable java.util.UUID sessionId) {
        sessionManagementService.revoke(principal.getId(), sessionId, "USER_REVOKED");
        return ResponseEntity.ok(ApiResponse.ok(new MessageResponse("Session revoked.")));
    }

    @DeleteMapping("/sessions")
    @SecurityRequirement(name = "bearerAuth")
    public ResponseEntity<ApiResponse<MessageResponse>> revokeAllSessions(@AuthenticationPrincipal CustomUserPrincipal principal) {
        sessionManagementService.revokeAll(principal.getId());
        return ResponseEntity.ok(ApiResponse.ok(new MessageResponse("All sessions revoked.")));
    }

    private ResponseCookie refreshCookie(String value) {
        return ResponseCookie.from("auth_refresh", value).httpOnly(true).secure(authProperties.isSecureCookies())
                .sameSite("Lax").path("/api/v1/auth").maxAge(jwtProperties.getRefreshTokenExpiration()).build();
    }

    private ResponseCookie csrfCookie(String value) {
        return ResponseCookie.from("auth_csrf", value).httpOnly(false).secure(authProperties.isSecureCookies())
                .sameSite("Lax").path("/api/v1/auth").maxAge(jwtProperties.getRefreshTokenExpiration()).build();
    }

    private ResponseCookie expiredCookie(String name, boolean httpOnly) {
        return ResponseCookie.from(name, "").httpOnly(httpOnly).secure(authProperties.isSecureCookies())
                .sameSite("Lax").path("/api/v1/auth").maxAge(0).build();
    }

    private static String csrfToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static void verifyCsrf(String cookie, String header) {
        if (cookie == null || header == null || !MessageDigest.isEqual(
                cookie.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                header.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            throw new org.springframework.security.access.AccessDeniedException("CSRF validation failed");
        }
    }

    private static java.net.InetAddress remoteAddress(HttpServletRequest request) {
        try { return java.net.InetAddress.getByName(request.getRemoteAddr()); }
        catch (java.net.UnknownHostException exception) { return null; }
    }
}
