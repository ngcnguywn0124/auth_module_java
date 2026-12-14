
package com.base.demo_auth_module.modules.auth.security;


import com.base.demo_auth_module.modules.auth.token.JwtTokenProvider;
import com.base.demo_auth_module.modules.session.repository.AuthSessionRepository;

import com.base.demo_auth_module.common.security.RestAuthenticationEntryPoint;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtTokenProvider jwtTokenProvider;
    private final AuthUserDetailsService userDetailsService;
    private final AuthSessionRepository sessionRepository;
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

        // Do not silently ignore an invalid supplied token.
        if (!jwtTokenProvider.isValid(token)) {
            reject(request, response);
            return;
        }

        try {
            UUID userId = jwtTokenProvider.getSubject(token);

            CustomUserPrincipal principal =
                    (CustomUserPrincipal) userDetailsService.loadUserById(userId);

            UUID sessionId = jwtTokenProvider.getSessionId(token);
            if (!principal.isEnabled() || !principal.isAccountNonLocked()
                    || !sessionRepository.isActiveForUser(sessionId, userId,
                    java.time.Instant.now().minus(java.time.Duration.ofDays(7)))) {
                reject(request, response);
                return;
            }
            principal.setSessionId(sessionId);

            // Check account status here if CustomUserPrincipal does not
            // already enforce it through a dedicated validation method.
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
