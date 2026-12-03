
package com.base.demo_auth_module.common.exception;

import com.base.demo_auth_module.common.response.ApiErrorResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.List;
import java.util.Objects;

@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler {

    private String getTraceId() {
        return MDC.get("traceId");
    }

    private String getPath(HttpServletRequest request) {
        return request.getRequestURI();
    }

    /**
     * Business exceptions
     */
    @ExceptionHandler(AppException.class)
    public ResponseEntity<ApiErrorResponse> handleAppException(
            AppException exception,
            HttpServletRequest request
    ) {
        ErrorCode errorCode = exception.getErrorCode();

        return ResponseEntity
                .status(errorCode.getStatus())
                .body(ApiErrorResponse.of(
                        errorCode,
                        exception.getMessage(),
                        getTraceId(),
                        getPath(request)
                ));
    }

    /**
     * Bean Validation errors: @Valid, @NotBlank, @Email, ...
     */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiErrorResponse> handleValidationException(
            MethodArgumentNotValidException exception,
            HttpServletRequest request
    ) {
        List<ApiErrorResponse.FieldError> details =
                exception.getBindingResult()
                        .getFieldErrors()
                        .stream()
                        .map(error -> new ApiErrorResponse.FieldError(
                                error.getField(),
                                Objects.requireNonNullElse(
                                        error.getDefaultMessage(),
                                        "Dữ liệu không hợp lệ"
                                )
                        ))
                        .toList();

        return ResponseEntity
                .badRequest()
                .body(ApiErrorResponse.validation(
                        ErrorCode.VALIDATION_ERROR,
                        details,
                        getTraceId(),
                        getPath(request)
                ));
    }

    /**
     * Constraint violations: @Validated on service/controller parameters
     */
    @ExceptionHandler(ConstraintViolationException.class)
    public ResponseEntity<ApiErrorResponse> handleConstraintViolation(
            ConstraintViolationException exception,
            HttpServletRequest request
    ) {
        List<ApiErrorResponse.FieldError> details =
                exception.getConstraintViolations()
                        .stream()
                        .map(violation -> new ApiErrorResponse.FieldError(
                                violation.getPropertyPath().toString(),
                                violation.getMessage()
                        ))
                        .toList();

        return ResponseEntity
                .badRequest()
                .body(ApiErrorResponse.validation(
                        ErrorCode.VALIDATION_ERROR,
                        details,
                        getTraceId(),
                        getPath(request)
                ));
    }

    /**
     * Invalid JSON request body
     */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiErrorResponse> handleInvalidRequestBody(
            HttpMessageNotReadableException exception,
            HttpServletRequest request
    ) {
        return ResponseEntity
                .badRequest()
                .body(ApiErrorResponse.of(
                        ErrorCode.VALIDATION_ERROR,
                        "Request body không hợp lệ hoặc sai định dạng",
                        getTraceId(),
                        getPath(request)
                ));
    }

    /**
     * Invalid credentials
     */
    @ExceptionHandler(BadCredentialsException.class)
    public ResponseEntity<ApiErrorResponse> handleBadCredentials(
            BadCredentialsException exception,
            HttpServletRequest request
    ) {
        ErrorCode errorCode = ErrorCode.INVALID_CREDENTIALS;

        return ResponseEntity
                .status(errorCode.getStatus())
                .body(ApiErrorResponse.of(
                        errorCode,
                        getTraceId(),
                        getPath(request)
                ));
    }

    /**
     * Access denied
     */
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ApiErrorResponse> handleAccessDenied(
            AccessDeniedException exception,
            HttpServletRequest request
    ) {
        ErrorCode errorCode = ErrorCode.FORBIDDEN;

        return ResponseEntity
                .status(errorCode.getStatus())
                .body(ApiErrorResponse.of(
                        errorCode,
                        getTraceId(),
                        getPath(request)
                ));
    }

    /**
     * Database constraint violations
     */
    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<ApiErrorResponse> handleDataIntegrityViolation(
            DataIntegrityViolationException exception,
            HttpServletRequest request
    ) {
        log.warn(
                "Database integrity violation. traceId={}, path={}",
                getTraceId(),
                getPath(request),
                exception
        );

        return ResponseEntity
                .status(ErrorCode.DATA_CONFLICT.getStatus())
                .body(ApiErrorResponse.of(
                        ErrorCode.DATA_CONFLICT,
                        getTraceId(),
                        getPath(request)
                ));
    }

    /**
     * Unexpected exceptions
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiErrorResponse> handleUncategorizedException(
            Exception exception,
            HttpServletRequest request
    ) {
        log.error(
                "Unexpected exception. traceId={}, path={}",
                getTraceId(),
                getPath(request),
                exception
        );

        ErrorCode errorCode = ErrorCode.UNCATEGORIZED_EXCEPTION;

        return ResponseEntity
                .status(errorCode.getStatus())
                .body(ApiErrorResponse.of(
                        errorCode,
                        getTraceId(),
                        getPath(request)
                ));
    }
}
