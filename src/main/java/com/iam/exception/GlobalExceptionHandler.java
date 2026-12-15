package com.iam.exception; // Package chứa các lớp xử lý ngoại lệ

import com.iam.dto.response.ApiResponse; // Chuẩn JSON trả về
import lombok.extern.slf4j.Slf4j; // Kích hoạt logger
import org.springframework.http.HttpStatus; // Mã HTTP
import org.springframework.http.ResponseEntity; // Đối tượng bọc HTTP Status + Body
import org.springframework.security.access.AccessDeniedException; // Lỗi không đủ quyền (@PreAuthorize trả false)
import org.springframework.security.core.AuthenticationException; // Lỗi xác thực (sai mật khẩu, chưa đăng nhập)
import org.springframework.validation.FieldError; // Lỗi từng trường dữ liệu khi @Valid thất bại
import org.springframework.web.bind.MethodArgumentNotValidException; // Ngoại lệ khi @Valid DTO thất bại
import org.springframework.web.bind.annotation.ExceptionHandler; // Đánh dấu hàm bắt từng loại Exception cụ thể
import org.springframework.web.bind.annotation.RestControllerAdvice; // Lắng nghe mọi ngoại lệ phát sinh từ tất cả Controller

import java.util.HashMap; // Map chứa danh sách lỗi từng field
import java.util.Map; // Interface Map

@RestControllerAdvice // Bắt toàn bộ Exception trong hệ thống để trả về JSON sạch đẹp thay vì stacktrace HTML
@Slf4j // Tạo biến log
public class GlobalExceptionHandler {

    @ExceptionHandler(AppException.class) // Bắt các lỗi nghiệp vụ chủ động ném ra bằng AppException
    public ResponseEntity<ApiResponse<Object>> handleAppException(AppException ex) {
        log.warn("AppException: code={}, message={}", ex.getErrorCode().name(), ex.getMessage()); // Ghi log cảnh báo
        return ResponseEntity
                .status(ex.getErrorCode().getHttpStatus()) // Trả đúng HttpStatus định nghĩa trong ErrorCode
                .body(ApiResponse.error(ex.getMessage())); // Trả JSON { success: false, message: ... }
    }

    @ExceptionHandler(AccessDeniedException.class) // Bắt lỗi khi @PreAuthorize("hasPermission(...)") trả về false
    public ResponseEntity<ApiResponse<Object>> handleAccessDeniedException(AccessDeniedException ex) {
        log.warn("AccessDeniedException: {}", ex.getMessage()); // Ghi log từ chối quyền
        return ResponseEntity
                .status(HttpStatus.FORBIDDEN) // Trả mã 403 Forbidden
                .body(ApiResponse.error("Bạn không có quyền thực hiện thao tác này"));
    }

    @ExceptionHandler(AuthenticationException.class) // Bắt lỗi xác thực (nhập sai username/password ở Self-IDP)
    public ResponseEntity<ApiResponse<Object>> handleAuthenticationException(AuthenticationException ex) {
        log.warn("AuthenticationException: {}", ex.getMessage()); // Ghi log lỗi xác thực
        return ResponseEntity
                .status(HttpStatus.UNAUTHORIZED) // Trả mã 401 Unauthorized
                .body(ApiResponse.error("Xác thực không thành công: " + ex.getMessage()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class) // Bắt lỗi validate DTO (@NotBlank, @Email, @Size...)
    public ResponseEntity<ApiResponse<Object>> handleValidationException(MethodArgumentNotValidException ex) {
        Map<String, String> errors = new HashMap<>(); // Gom lỗi theo từng tên trường
        for (FieldError fieldError : ex.getBindingResult().getFieldErrors()) {
            errors.put(fieldError.getField(), fieldError.getDefaultMessage());
        }
        log.warn("Validation error: {}", errors); // Ghi log lỗi dữ liệu đầu vào
        return ResponseEntity
                .status(HttpStatus.BAD_REQUEST) // Trả mã 400 Bad Request
                .body(ApiResponse.<Object>builder()
                        .success(false)
                        .message("Dữ liệu không hợp lệ")
                        .data(errors)
                        .build());
    }

    @ExceptionHandler(Exception.class) // Bắt mọi lỗi hệ thống bất ngờ khác chưa được xử lý riêng
    public ResponseEntity<ApiResponse<Object>> handleGeneralException(Exception ex) {
        log.error("Unhandled Exception occurred: ", ex); // Ghi log ERROR kèm stacktrace để debug
        return ResponseEntity
                .status(HttpStatus.INTERNAL_SERVER_ERROR) // Trả mã 500 Internal Server Error
                .body(ApiResponse.error("Đã xảy ra lỗi hệ thống: " + ex.getMessage()));
    }
}
