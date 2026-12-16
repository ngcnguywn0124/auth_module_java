package com.base.demo_auth_module.common.exception;

import org.springframework.http.HttpStatus;

import lombok.Getter;

@Getter
public enum ErrorCode {

    //====================================================
    // AUTHENTICATION & AUTHORIZATION
    //====================================================
    UNCATEGORIZED_EXCEPTION("UNCATEGORIZED_EXCEPTION", "Lỗi không xác định", HttpStatus.INTERNAL_SERVER_ERROR),

    VALIDATION_ERROR("VALIDATION_ERROR", "Dữ liệu không hợp lệ", HttpStatus.BAD_REQUEST),
    DATA_CONFLICT("DATA_CONFLICT","Dữ liệu bị xung đột hoặc vi phạm ràng buộc", HttpStatus.CONFLICT),
    EMAIL_ALREADY_EXISTS("EMAIL_ALREADY_EXISTS", "Email đã tồn tại", HttpStatus.CONFLICT),
    PHONE_ALREADY_EXISTS("PHONE_ALREADY_EXISTS", "Số điện thoại đã tồn tại", HttpStatus.CONFLICT),

    USER_NOT_FOUND("USER_NOT_FOUND", "Không tìm thấy người dùng", HttpStatus.NOT_FOUND),
    SESSION_NOT_FOUND("SESSION_NOT_FOUND", "Không tìm thấy phiên đăng nhập", HttpStatus.NOT_FOUND),
    ROLE_NOT_FOUND("ROLE_NOT_FOUND", "Không tìm thấy vai trò", HttpStatus.NOT_FOUND),
    ROLE_ALREADY_EXISTS("ROLE_ALREADY_EXISTS", "Vai trò đã tồn tại", HttpStatus.CONFLICT),

    INVALID_CREDENTIALS("INVALID_CREDENTIALS", "Email/số điện thoại hoặc mật khẩu không đúng", HttpStatus.UNAUTHORIZED),
    ACCOUNT_LOCKED("ACCOUNT_LOCKED", "Tài khoản đang bị khóa", HttpStatus.LOCKED),
    ACCOUNT_INACTIVE("ACCOUNT_INACTIVE", "Tài khoản chưa được kích hoạt", HttpStatus.FORBIDDEN),

    UNAUTHORIZED("UNAUTHORIZED", "Bạn chưa đăng nhập", HttpStatus.UNAUTHORIZED),
    FORBIDDEN("FORBIDDEN", "Bạn không có quyền truy cập", HttpStatus.FORBIDDEN),

    REFRESH_TOKEN_INVALID("REFRESH_TOKEN_INVALID", "Refresh token không hợp lệ", HttpStatus.UNAUTHORIZED),
    REFRESH_TOKEN_EXPIRED("REFRESH_TOKEN_EXPIRED", "Refresh token đã hết hạn", HttpStatus.UNAUTHORIZED),
    REFRESH_TOKEN_REVOKED("REFRESH_TOKEN_REVOKED", "Refresh token đã bị thu hồi", HttpStatus.UNAUTHORIZED),

    VERIFICATION_CODE_INVALID("VERIFICATION_CODE_INVALID", "Mã xác thực không hợp lệ", HttpStatus.BAD_REQUEST),
    VERIFICATION_CODE_EXPIRED("VERIFICATION_CODE_EXPIRED", "Mã xác thực đã hết hạn", HttpStatus.BAD_REQUEST),
    VERIFICATION_CODE_USED("VERIFICATION_CODE_USED", "Mã xác thực đã được sử dụng", HttpStatus.BAD_REQUEST),

    PASSWORD_NOT_MATCH("PASSWORD_NOT_MATCH", "Mật khẩu hiện tại không đúng", HttpStatus.BAD_REQUEST),
    NEW_PASSWORD_SAME_AS_OLD("NEW_PASSWORD_SAME_AS_OLD", "Mật khẩu mới không được trùng với mật khẩu cũ", HttpStatus.BAD_REQUEST),
    TERMS_NOT_ACCEPTED("TERMS_NOT_ACCEPTED", "Bạn phải đồng ý với điều khoản sử dụng", HttpStatus.BAD_REQUEST),
    SYSTEM_ROLE_CANNOT_BE_DELETED("SYSTEM_ROLE_CANNOT_BE_DELETED", "Không thể xóa hoặc chỉnh sửa vai trò mặc định của hệ thống", HttpStatus.BAD_REQUEST),
    CANNOT_DELETE_SELF("CANNOT_DELETE_SELF", "Bạn không thể tự xóa tài khoản của chính mình", HttpStatus.BAD_REQUEST),
    CANNOT_MODIFY_SELF("CANNOT_MODIFY_SELF", "Bạn không thể tự chỉnh sửa thông tin tài khoản của chính mình từ trang quản trị", HttpStatus.BAD_REQUEST),
    HIERARCHY_VIOLATION("HIERARCHY_VIOLATION", "Bạn không thể quản lý hoặc gán vai trò có cấp bậc bằng hoặc cao hơn vai trò của bạn", HttpStatus.FORBIDDEN),
    OTP_COOLDOWN("OTP_COOLDOWN", "Vui lòng đợi 30 giây trước khi yêu cầu gửi lại mã", HttpStatus.TOO_MANY_REQUESTS),
    RATE_LIMIT_EXCEEDED("RATE_LIMIT_EXCEEDED", "Quá nhiều yêu cầu. Vui lòng thử lại sau.", HttpStatus.TOO_MANY_REQUESTS),
    SUPER_ADMIN_ALREADY_EXISTS("SUPER_ADMIN_ALREADY_EXISTS", "Chỉ được phép có duy nhất một Super Admin trong hệ thống", HttpStatus.BAD_REQUEST),
    CANNOT_DELETE_SUPER_ADMIN("CANNOT_DELETE_SUPER_ADMIN", "Không thể xóa tài khoản Super Admin", HttpStatus.BAD_REQUEST),
    CANNOT_LOCK_SUPER_ADMIN("CANNOT_LOCK_SUPER_ADMIN", "Không thể khóa hoặc vô hiệu hóa tài khoản Super Admin", HttpStatus.BAD_REQUEST),
    SUPER_ADMIN_ROLES_MUTATION_DENIED("SUPER_ADMIN_ROLES_MUTATION_DENIED", "Không thể thay đổi vai trò của Super Admin", HttpStatus.BAD_REQUEST),
    ONLY_SUPER_ADMIN_CAN_UPDATE_SENSITIVE_FIELDS("ONLY_SUPER_ADMIN_CAN_UPDATE_SENSITIVE_FIELDS", "Chỉ Super Admin mới được quyền cập nhật email và số điện thoại", HttpStatus.FORBIDDEN);


    private final String code;
    private final String message;
    private final HttpStatus status;

    ErrorCode(String code, String message, HttpStatus status) {
        this.code = code;
        this.message = message;
        this.status = status;
    }
    }
