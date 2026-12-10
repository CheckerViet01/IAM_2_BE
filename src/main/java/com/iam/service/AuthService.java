package com.iam.service; // Package chứa các lớp xử lý nghiệp vụ (Service)

import com.iam.dto.request.LoginRequest; // DTO đăng nhập
import com.iam.dto.request.LogoutRequest; // DTO đăng xuất
import com.iam.dto.request.RefreshTokenRequest; // DTO làm mới token
import com.iam.dto.request.RegisterRequest; // DTO đăng ký
import com.iam.dto.response.LoginResponse; // DTO kết quả đăng nhập/đăng ký
import com.iam.dto.response.TokenResponse; // DTO kết quả token

// Interface định nghĩa chiến lược xác thực (Strategy Pattern) cho phép chuyển đổi linh hoạt giữa KeycloakAuthServiceImpl và SelfAuthServiceImpl
public interface AuthService {

    LoginResponse login(LoginRequest request); // Xử lý đăng nhập

    LoginResponse register(RegisterRequest request); // Xử lý đăng ký tài khoản mới

    TokenResponse refreshToken(RefreshTokenRequest request); // Làm mới Access Token

    void logout(LogoutRequest request); // Đăng xuất và thu hồi token
}
