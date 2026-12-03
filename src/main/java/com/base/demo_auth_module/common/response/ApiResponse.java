
package com.base.demo_auth_module.common.response;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiResponse<T>(
        boolean success,
        String code,
        String message,
        T data,
        String traceId,
        Instant timestamp
) {

    private static final String SUCCESS_CODE = "SUCCESS";
    private static final String DEFAULT_SUCCESS_MESSAGE = "Thành công";

    public static <T> ApiResponse<T> ok(T data) {
        return ok(DEFAULT_SUCCESS_MESSAGE, data);
    }

    public static <T> ApiResponse<T> ok(String message, T data) {
        return new ApiResponse<>(
                true,
                SUCCESS_CODE,
                message,
                data,
                null,
                Instant.now()
        );
    }

    public static <T> ApiResponse<T> ok(
            String message,
            T data,
            String traceId
    ) {
        return new ApiResponse<>(
                true,
                SUCCESS_CODE,
                message,
                data,
                traceId,
                Instant.now()
        );
    }
}
