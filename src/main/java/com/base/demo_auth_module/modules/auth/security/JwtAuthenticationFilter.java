
package com.base.demo_auth_module.modules.auth.security;


import com.base.demo_auth_module.config.AuthProperties;
import com.base.demo_auth_module.modules.auth.token.JwtService;
import com.base.demo_auth_module.modules.session.repository.AuthSessionRepository;

import com.base.demo_auth_module.common.security.RestAuthenticationEntryPoint;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtService jwtService;
    private final AuthUserDetailsService userDetailsService;
    private final AuthSessionRepository sessionRepository;
    private final AuthProperties authProperties;
    private final RestAuthenticationEntryPoint authenticationEntryPoint;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        String token = resolveToken(request);

        // No Bearer token: continue as an unauthenticated request.
        if (token == null) {
            filterChain.doFilter(request, response);
            return;
        }

        final JwtService.VerifiedAccessToken verified;
        try {
            verified = jwtService.verifyAccessToken(token);
        } catch (JwtException | IllegalArgumentException exception) {
            reject(request, response);
            return;
        }

        try {
            UUID userId = verified.userId();
            UUID sessionId = verified.sessionId();

            CustomUserPrincipal principal =
                    (CustomUserPrincipal) userDetailsService.loadUserById(userId);

            Instant idleCutoff = Instant.now().minus(authProperties.getSessionIdleTimeout());
            if (!principal.isEnabled() || !principal.isAccountNonLocked()
                    || !sessionRepository.isActiveForUser(sessionId, userId, idleCutoff)) {
                reject(request, response);
                return;
            }
            principal.setSessionId(sessionId);

            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(
                            principal,
                            null,
                            principal.getAuthorities()
                    );

            authentication.setDetails(
                    new WebAuthenticationDetailsSource().buildDetails(request)
            );

            SecurityContextHolder.getContext().setAuthentication(authentication);

            filterChain.doFilter(request, response);

        } catch (UsernameNotFoundException | BadCredentialsException exception) {
            SecurityContextHolder.clearContext();
            reject(request, response);
        }
    }

    private String resolveToken(HttpServletRequest request) {
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);

        if (!StringUtils.hasText(authorization)) {
            return null;
        }

        if (!authorization.regionMatches(
                true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length()
        )) {
            return null;
        }

        String token = authorization.substring(BEARER_PREFIX.length()).trim();

        return StringUtils.hasText(token) ? token : "";
    }

    private void reject(
            HttpServletRequest request,
            HttpServletResponse response
    ) throws IOException, ServletException {

        SecurityContextHolder.clearContext();

        authenticationEntryPoint.commence(
                request,
                response,
                new BadCredentialsException("Invalid access token")
        );
    }
}
