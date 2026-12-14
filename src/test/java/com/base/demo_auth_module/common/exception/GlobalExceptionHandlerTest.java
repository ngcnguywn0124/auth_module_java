package com.base.demo_auth_module.common.exception;

import com.base.demo_auth_module.common.response.ApiErrorResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.http.HttpStatus;

import static org.junit.jupiter.api.Assertions.assertEquals;

class GlobalExceptionHandlerTest {
    @Test
    void mapsRateLimitErrorCodeTo429Envelope() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        var response = new GlobalExceptionHandler().handleAppException(
                new AppException(ErrorCode.RATE_LIMIT_EXCEEDED), request);

        assertEquals(HttpStatus.TOO_MANY_REQUESTS, response.getStatusCode());
        ApiErrorResponse body = response.getBody();
        assertEquals("RATE_LIMIT_EXCEEDED", body.code());
        assertEquals("/api/v1/auth/login", body.path());
    }

    @Test
    void mapsInvalidVerificationErrorCodeToBadRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/v1/auth/reset-password");
        var response = new GlobalExceptionHandler().handleAppException(
                new AppException(ErrorCode.VERIFICATION_CODE_INVALID), request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertEquals("VERIFICATION_CODE_INVALID", response.getBody().code());
    }
}
