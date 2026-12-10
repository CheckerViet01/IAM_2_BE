package com.iam.dto.response; // Package chứa các DTO Response

import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class TokenResponse { // DTO chứa bộ Token trả về từ Keycloak hoặc Self-IDP khi Login / Refresh

    private String accessToken; // Chuỗi Access Token
    private String refreshToken; // Chuỗi Refresh Token
    private String tokenType; // Loại token (thường là "Bearer")
    private Long expiresIn; // Thời hạn sống tính bằng giây
}
