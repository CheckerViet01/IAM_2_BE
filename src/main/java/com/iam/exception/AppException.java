package com.iam.exception; // Package chứa các lớp xử lý ngoại lệ

import lombok.Getter; // Sinh getter

@Getter // Cho phép GlobalExceptionHandler lấy ra errorCode
public class AppException extends RuntimeException { // Kế thừa RuntimeException để Spring tự rollback @Transactional khi có lỗi

    private final ErrorCode errorCode; // Mã lỗi chuẩn đi kèm HttpStatus

    public AppException(ErrorCode errorCode) { // Constructor dùng thông báo mặc định của ErrorCode
        super(errorCode.getMessage());
        this.errorCode = errorCode;
    }

    public AppException(ErrorCode errorCode, String customMessage) { // Constructor dùng thông báo lỗi tùy chỉnh chi tiết hơn
        super(customMessage);
        this.errorCode = errorCode;
    }
}
