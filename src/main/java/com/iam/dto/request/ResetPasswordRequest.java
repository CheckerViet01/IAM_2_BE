package com.iam.dto.request; // Package chứa các DTO Request

import jakarta.validation.constraints.NotBlank; // Kiểm tra chuỗi không rỗng
import jakarta.validation.constraints.Size; // Kiểm tra độ dài
import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class ResetPasswordRequest { // DTO dùng cho Admin đặt lại mật khẩu cho User

    @NotBlank(message = "Mật khẩu mới không được để trống") // Bắt buộc nhập mật khẩu mới
    @Size(min = 6, message = "Mật khẩu tối thiểu 6 ký tự") // Độ dài tối thiểu 6 ký tự
    private String newPassword; // Mật khẩu mới sẽ gán cho User
}
