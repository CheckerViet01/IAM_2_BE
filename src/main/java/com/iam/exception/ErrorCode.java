package com.iam.exception; // Package chứa các lớp xử lý ngoại lệ

import lombok.Getter; // Sinh getter
import org.springframework.http.HttpStatus; // Mã trạng thái HTTP chuẩn

@Getter // Cho phép lấy message và httpStatus
public enum ErrorCode { // Enum định nghĩa tập trung toàn bộ mã lỗi nghiệp vụ của hệ thống
    UNCATEGORIZED_EXCEPTION("Lỗi hệ thống không xác định", HttpStatus.INTERNAL_SERVER_ERROR), // 500
    INVALID_KEY("Khóa không hợp lệ", HttpStatus.BAD_REQUEST), // 400
    USER_NOT_FOUND("Không tìm thấy người dùng", HttpStatus.NOT_FOUND), // 404
    USER_EXISTED("Tên đăng nhập hoặc email đã tồn tại", HttpStatus.CONFLICT), // 409
    USER_LOCKED("Tài khoản đã bị khóa", HttpStatus.FORBIDDEN), // 403
    USER_DELETED("Tài khoản đã bị xóa", HttpStatus.GONE), // 410
    INVALID_CREDENTIALS("Tên đăng nhập hoặc mật khẩu không chính xác", HttpStatus.UNAUTHORIZED), // 401
    UNAUTHENTICATED("Chưa xác thực danh tính", HttpStatus.UNAUTHORIZED), // 401
    UNAUTHORIZED("Bạn không có quyền thực hiện hành động này", HttpStatus.FORBIDDEN), // 403
    ROLE_NOT_FOUND("Không tìm thấy vai trò", HttpStatus.NOT_FOUND), // 404
    ROLE_EXISTED("Mã vai trò đã tồn tại", HttpStatus.CONFLICT), // 409
    PERMISSION_NOT_FOUND("Không tìm thấy quyền", HttpStatus.NOT_FOUND), // 404
    PERMISSION_EXISTED("Mã quyền đã tồn tại", HttpStatus.CONFLICT), // 409
    CANNOT_DELETE_SYSTEM_ROLE("Không thể xóa vai trò hệ thống", HttpStatus.BAD_REQUEST), // 400
    INVALID_REQUEST("Yêu cầu không hợp lệ", HttpStatus.BAD_REQUEST), // 400
    INTERNAL_SERVER_ERROR("Lỗi hệ thống nội bộ", HttpStatus.INTERNAL_SERVER_ERROR), // 500
    TOKEN_EXPIRED("Token đã hết hạn", HttpStatus.UNAUTHORIZED), // 401
    TOKEN_INVALID("Token không hợp lệ", HttpStatus.UNAUTHORIZED), // 401
    KEYCLOAK_ERROR("Lỗi tương tác với Identity Server Keycloak", HttpStatus.BAD_GATEWAY); // 502

    private final String message; // Thông báo lỗi tiếng Việt mặc định
    private final HttpStatus httpStatus; // Mã HTTP Status tương ứng

    ErrorCode(String message, HttpStatus httpStatus) {
        this.message = message;
        this.httpStatus = httpStatus;
    }
}
