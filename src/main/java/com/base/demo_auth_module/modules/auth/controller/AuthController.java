package com.base.demo_auth_module.modules.auth.controller;

import com.base.demo_auth_module.modules.auth.security.CustomUserPrincipal;
import com.base.demo_auth_module.modules.session.service.SessionManagementService;
import com.base.demo_auth_module.modules.user.entity.User;

import com.base.demo_auth_module.common.response.ApiResponse;
import com.base.demo_auth_module.config.AuthProperties;
import com.base.demo_auth_module.modules.auth.service.AuthService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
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
import org.springframework.web.bind.annotation.ResponseStatus;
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
    private final SessionManagementService sessionManagementService;
    private static final SecureRandom RANDOM = new SecureRandom();

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public ApiResponse<Message> register(@Valid @RequestBody RegisterRequest request,
                                         HttpServletRequest servletRequest) {
        authService.register(request.email(), request.password(), request.fullName(), servletRequest.getRemoteAddr());
        return ApiResponse.ok("If the address can be registered, verification instructions will be sent.",
                new Message("Check your email for verification instructions."));
    }

    @PostMapping("/verify-email")
    public ApiResponse<Message> verifyEmail(@Valid @RequestBody VerifyEmailRequest request,
                                            HttpServletRequest servletRequest) {
        authService.verifyEmail(request.token(), servletRequest.getRemoteAddr());
        return ApiResponse.ok("Email verified.", new Message("Your account is active."));
    }

    @PostMapping("/resend-verification")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public ApiResponse<Message> resendVerification(@Valid @RequestBody ResendVerificationRequest request,
                                                    HttpServletRequest servletRequest) {
        authService.resendVerification(request.email(), servletRequest.getRemoteAddr());
        return ApiResponse.ok("If verification is pending, instructions will be sent.",
                new Message("If verification is pending, instructions will be sent."));
    }

    @PostMapping("/forgot-password")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public ApiResponse<Message> forgotPassword(@Valid @RequestBody ForgotPasswordRequest request,
                                                HttpServletRequest servletRequest) {
        authService.requestPasswordReset(request.email(), servletRequest.getRemoteAddr());
        return ApiResponse.ok("If the account is eligible, reset instructions will be sent.",
                new Message("If the account is eligible, reset instructions will be sent."));
    }

    @PostMapping("/reset-password")
    public ApiResponse<Message> resetPassword(@Valid @RequestBody ResetPasswordRequest request,
                                               HttpServletRequest servletRequest) {
        authService.resetPassword(request.token(), request.newPassword(), servletRequest.getRemoteAddr());
        return ApiResponse.ok(new Message("Password changed. Sign in again."));
    }

    @PostMapping("/change-password")
    @SecurityRequirement(name = "bearerAuth")
    public ApiResponse<Message> changePassword(@AuthenticationPrincipal CustomUserPrincipal principal,
                                                @Valid @RequestBody ChangePasswordRequest request,
                                                HttpServletRequest servletRequest) {
        authService.changePassword(principal, request.currentPassword(), request.newPassword(),
                servletRequest.getRemoteAddr());
        return ApiResponse.ok(new Message("Password changed. Other sessions have been signed out."));
    }

    @PostMapping("/login")
    public ResponseEntity<ApiResponse<WebLoginResponse>> login(@Valid @RequestBody LoginRequest request,
                                                               HttpServletRequest servletRequest) {
        AuthService.LoginResult result = authService.login(request.email(), request.password(),
                "WEB", request.deviceName(), servletRequest.getHeader("User-Agent"), remoteAddress(servletRequest));
        String csrf = csrfToken();
        return ResponseEntity.ok()
                .header("Set-Cookie", refreshCookie(result.refreshToken()).toString())
                .header("Set-Cookie", csrfCookie(csrf).toString())
                .body(ApiResponse.ok(new WebLoginResponse(result.accessToken(), result.expiresIn(), result.user(), csrf)));
    }

    @PostMapping("/mobile/login")
    public ApiResponse<AuthService.LoginResult> mobileLogin(@Valid @RequestBody LoginRequest request,
                                                            HttpServletRequest servletRequest) {
        return ApiResponse.ok(authService.login(request.email(), request.password(),
                request.deviceType(), request.deviceName(), servletRequest.getHeader("User-Agent"), remoteAddress(servletRequest)));
    }

    @PostMapping("/refresh")
    public ResponseEntity<ApiResponse<WebLoginResponse>> webRefresh(
            @CookieValue(name = "auth_refresh", required = false) String refreshToken,
            @CookieValue(name = "auth_csrf", required = false) String csrfCookie,
            @RequestHeader(name = "X-CSRF-Token", required = false) String csrfHeader) {
        verifyCsrf(csrfCookie, csrfHeader);
        AuthService.LoginResult result = authService.refresh(refreshToken == null ? "" : refreshToken);
        String nextCsrf = csrfToken();
        return ResponseEntity.ok()
                .header("Set-Cookie", refreshCookie(result.refreshToken()).toString())
                .header("Set-Cookie", csrfCookie(nextCsrf).toString())
                .body(ApiResponse.ok(new WebLoginResponse(result.accessToken(), result.expiresIn(), result.user(), nextCsrf)));
    }

    @PostMapping("/mobile/refresh")
    public ApiResponse<AuthService.LoginResult> mobileRefresh(@Valid @RequestBody RefreshRequest request) {
        return ApiResponse.ok(authService.refresh(request.refreshToken()));
    }

    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<Message>> webLogout(
            @CookieValue(name = "auth_refresh", required = false) String refreshToken,
            @CookieValue(name = "auth_csrf", required = false) String csrfCookie,
            @RequestHeader(name = "X-CSRF-Token", required = false) String csrfHeader) {
        verifyCsrf(csrfCookie, csrfHeader);
        authService.logout(refreshToken);
        return ResponseEntity.ok().header("Set-Cookie", expiredCookie("auth_refresh", true).toString())
                .header("Set-Cookie", expiredCookie("auth_csrf", false).toString())
                .body(ApiResponse.ok(new Message("Logged out.")));
    }

    @PostMapping("/mobile/logout")
    public ApiResponse<Message> mobileLogout(@Valid @RequestBody RefreshRequest request) {
        authService.logout(request.refreshToken());
        return ApiResponse.ok(new Message("Logged out."));
    }

    @GetMapping("/me")
    @SecurityRequirement(name = "bearerAuth")
    public ApiResponse<AuthService.AccountView> me(@AuthenticationPrincipal CustomUserPrincipal principal) {
        return ApiResponse.ok(authService.account(principal));
    }

    @GetMapping("/sessions")
    @SecurityRequirement(name = "bearerAuth")
    public ApiResponse<java.util.List<SessionManagementService.SessionView>> sessions(
            @AuthenticationPrincipal CustomUserPrincipal principal) {
        return ApiResponse.ok(sessionManagementService.list(principal.getId()));
    }

    @DeleteMapping("/sessions/{sessionId}")
    @SecurityRequirement(name = "bearerAuth")
    public ApiResponse<Message> revokeSession(@AuthenticationPrincipal CustomUserPrincipal principal,
                                               @PathVariable java.util.UUID sessionId) {
        sessionManagementService.revoke(principal.getId(), sessionId, "USER_REVOKED");
        return ApiResponse.ok(new Message("Session revoked."));
    }

    @DeleteMapping("/sessions")
    @SecurityRequirement(name = "bearerAuth")
    public ApiResponse<Message> revokeAllSessions(@AuthenticationPrincipal CustomUserPrincipal principal) {
        sessionManagementService.revokeAll(principal.getId());
        return ApiResponse.ok(new Message("All sessions revoked."));
    }

    public record RegisterRequest(@NotBlank @Email @Size(max = 254) String email,
                                  @NotBlank @Size(min = 12, max = 128) String password,
                                  @NotBlank @Size(max = 150) String fullName) { }
    public record VerifyEmailRequest(@NotBlank @Size(max = 128) String token) { }
    public record ResendVerificationRequest(@NotBlank @Email @Size(max = 254) String email) { }
    public record LoginRequest(@NotBlank @Email @Size(max = 254) String email,
                               @NotBlank @Size(max = 128) String password,
                               @Size(max = 30) String deviceType,
                               @Size(max = 150) String deviceName) { }
    public record RefreshRequest(@NotBlank @Size(max = 128) String refreshToken) { }
    public record ForgotPasswordRequest(@NotBlank @Email @Size(max = 254) String email) { }
    public record ResetPasswordRequest(@NotBlank @Size(max = 128) String token,
                                       @NotBlank @Size(min = 12, max = 128) String newPassword) { }
    public record ChangePasswordRequest(@NotBlank @Size(max = 128) String currentPassword,
                                        @NotBlank @Size(min = 12, max = 128) String newPassword) { }
    public record WebLoginResponse(String accessToken, long expiresIn, AuthService.AccountView user,
                                   String csrfToken) { }
    public record Message(String message) { }

    private ResponseCookie refreshCookie(String value) {
        return ResponseCookie.from("auth_refresh", value).httpOnly(true).secure(authProperties.isSecureCookies())
                .sameSite("Lax").path("/api/v1/auth").maxAge(java.time.Duration.ofDays(7)).build();
    }

    private ResponseCookie csrfCookie(String value) {
        return ResponseCookie.from("auth_csrf", value).httpOnly(false).secure(authProperties.isSecureCookies())
                .sameSite("Lax").path("/api/v1/auth").maxAge(java.time.Duration.ofDays(7)).build();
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
