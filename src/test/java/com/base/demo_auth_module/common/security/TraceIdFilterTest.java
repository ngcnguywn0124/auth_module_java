package com.base.demo_auth_module.common.security;

import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.*;

class TraceIdFilterTest {
    private final TraceIdFilter filter = new TraceIdFilter();

    @AfterEach
    void clearMdc() {
        MDC.clear();
    }

    @Test
    void propagatesSafeTraceIdAndClearsMdcAfterRequest() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/resource");
        request.addHeader(TraceIdFilter.HEADER_NAME, "req-123.safe");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (ServletRequest req, ServletResponse res) ->
                assertEquals("req-123.safe", MDC.get("traceId")));

        assertEquals("req-123.safe", response.getHeader(TraceIdFilter.HEADER_NAME));
        assertNull(MDC.get("traceId"));
    }

    @Test
    void replacesUnsafeTraceIdWithGeneratedIdentifier() throws IOException, jakarta.servlet.ServletException {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/resource");
        request.addHeader(TraceIdFilter.HEADER_NAME, "spoofed\r\nvalue");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (ServletRequest req, ServletResponse res) -> { });

        assertNotEquals("spoofed\r\nvalue", response.getHeader(TraceIdFilter.HEADER_NAME));
        assertNotNull(response.getHeader(TraceIdFilter.HEADER_NAME));
    }
}
