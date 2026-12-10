package com.iam.dto.response; // Package chứa các lớp DTO trả về dữ liệu Response cho Client

import com.fasterxml.jackson.annotation.JsonInclude; // Cấu hình bỏ qua các trường null khi chuyển sang JSON
import lombok.*; // Lombok

import java.time.LocalDateTime; // Kiểu ngày giờ

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
@JsonInclude(JsonInclude.Include.NON_NULL) // Không xuất hiện các trường có giá trị null trong JSON trả về
public class ApiResponse<T> { // Lớp bọc kết quả JSON chuẩn cho toàn bộ API trong hệ thống

    @Builder.Default // Giá trị mặc định khi dùng Builder
    private boolean success = true; // Cờ báo trạng thái thành công (true) hay thất bại (false)

    private String message; // Thông báo tiếng Việt mô tả kết quả

    private T data; // Dữ liệu chính trả về (kiểu Generic T)

    @Builder.Default // Tự động lấy thời gian hiện tại
    private LocalDateTime timestamp = LocalDateTime.now(); // Thời điểm Server phản hồi

    public static <T> ApiResponse<T> ok(T data) { // Hàm tạo nhanh response thành công với message mặc định
        return ApiResponse.<T>builder()
                .success(true) // Đánh dấu thành công
                .message("Thao tác thành công") // Thông báo mặc định
                .data(data) // Gắn dữ liệu trả về
                .build(); // Tạo đối tượng ApiResponse
    }

    public static <T> ApiResponse<T> ok(String message, T data) { // Hàm tạo nhanh response thành công với message tùy chỉnh
        return ApiResponse.<T>builder()
                .success(true) // Đánh dấu thành công
                .message(message) // Gắn thông báo tùy chỉnh
                .data(data) // Gắn dữ liệu trả về
                .build(); // Tạo đối tượng ApiResponse
    }

    public static <T> ApiResponse<T> error(String message) { // Hàm tạo nhanh response thất bại
        return ApiResponse.<T>builder()
                .success(false) // Đánh dấu thất bại
                .message(message) // Gắn thông báo lỗi
                .build(); // Tạo đối tượng ApiResponse
    }
}
