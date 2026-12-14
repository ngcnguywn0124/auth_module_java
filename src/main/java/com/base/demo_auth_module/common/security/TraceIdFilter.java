package com.base.demo_auth_module.common.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;
import java.util.regex.Pattern;

/** Adds a safe request correlation identifier before security and MVC processing. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class TraceIdFilter extends OncePerRequestFilter {
    public static final String HEADER_NAME = "X-Trace-Id";
    private static final Pattern SAFE_TRACE_ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String supplied = request.getHeader(HEADER_NAME);
        String traceId = supplied != null && SAFE_TRACE_ID.matcher(supplied).matches()
                ? supplied : UUID.randomUUID().toString();
        try {
            MDC.put("traceId", traceId);
            String remoteAddress = request.getRemoteAddr();
            if (remoteAddress != null && remoteAddress.length() <= 64) {
                MDC.put("remoteAddress", remoteAddress);
            }
            String userAgent = request.getHeader("User-Agent");
            if (userAgent != null) {
                MDC.put("userAgent", userAgent.substring(0, Math.min(userAgent.length(), 512)));
            }
            response.setHeader(HEADER_NAME, traceId);
            filterChain.doFilter(request, response);
        } finally {
            MDC.remove("traceId");
            MDC.remove("remoteAddress");
            MDC.remove("userAgent");
        }
    }
}
