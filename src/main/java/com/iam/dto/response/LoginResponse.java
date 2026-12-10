package com.iam.dto.response; // Package chứa các DTO Response

import com.fasterxml.jackson.annotation.JsonInclude; // Ẩn trường null khỏi JSON
import lombok.*; // Lombok

import java.util.Map; // Interface Map

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
@JsonInclude(JsonInclude.Include.NON_NULL) // Chỉ trả về các trường khác null trong JSON
public class LoginResponse { // DTO kết quả cho API Đăng nhập, Đăng ký và Xác thực 2FA

    private String message; // Thông báo kết quả
    private String provider; // Chế độ xác thực đang dùng: "KEYCLOAK" hoặc "SELF"
    private String loginUrl; // Đường dẫn trang đăng nhập Keycloak (trả về khi gọi /login không truyền body ở mode Keycloak)
    private Boolean requires2fa; // Cờ báo tài khoản đang bật 2FA, yêu cầu nhập OTP trước khi cấp Token
    private String accessToken; // Chuỗi JWT Access Token dùng gắn vào Header Authorization
    private String refreshToken; // Chuỗi Refresh Token dùng để làm mới Access Token khi hết hạn
    private String tokenType; // Loại token (mặc định là "Bearer")
    private Long expiresIn; // Thời gian sống của Access Token (tính bằng giây)
    private String username; // Tên đăng nhập của người dùng
    private Map<String, Object> user; // Thông tin chi tiết hồ sơ, roles và permissions của người dùng
}
