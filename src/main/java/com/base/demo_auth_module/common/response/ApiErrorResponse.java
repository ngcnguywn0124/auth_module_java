
package com.base.demo_auth_module.common.response;

import com.base.demo_auth_module.common.exception.ErrorCode;
import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiErrorResponse(
        boolean success,
        String code,
        String message,
        List<FieldError> details,
        String traceId,
        String path,
        Instant timestamp
) {

    public ApiErrorResponse {
        success = false;
    }

    public record FieldError(
            String field,
            String message
    ) {}

    public static ApiErrorResponse of(
            ErrorCode errorCode,
            String traceId,
            String path
    ) {
        return of(
                errorCode,
                errorCode.getMessage(),
                traceId,
                path
        );
    }

    public static ApiErrorResponse of(
            ErrorCode errorCode,
            String message,
            String traceId,
            String path
    ) {
        return new ApiErrorResponse(
                false,
                errorCode.getCode(),
                message,
                null,
                traceId,
                path,
                Instant.now()
        );
    }

    public static ApiErrorResponse validation(
            ErrorCode errorCode,
            List<FieldError> details,
            String traceId,
            String path
    ) {
        return new ApiErrorResponse(
                false,
                errorCode.getCode(),
                errorCode.getMessage(),
                details,
                traceId,
                path,
                Instant.now()
        );
    }
}
