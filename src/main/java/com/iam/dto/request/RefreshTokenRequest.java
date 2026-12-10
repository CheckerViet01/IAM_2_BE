package com.iam.dto.request; // Package chứa các DTO Request

import jakarta.validation.constraints.NotBlank; // Kiểm tra chuỗi không rỗng
import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class RefreshTokenRequest { // DTO dùng cho API làm mới Access Token

    @NotBlank(message = "Refresh token không được để trống") // Bắt buộc phải gửi kèm Refresh Token
    private String refreshToken; // Chuỗi Refresh Token dùng để xin cấp Access Token mới
}
