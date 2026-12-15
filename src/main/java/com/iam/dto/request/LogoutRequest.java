package com.iam.dto.request; // Package chứa các DTO Request

import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class LogoutRequest { // DTO dùng cho API Đăng xuất

    private String refreshToken; // Chuỗi Refresh Token cần thu hồi (ở Self-IDP) hoặc gửi lên Keycloak để hủy phiên SSO
}
