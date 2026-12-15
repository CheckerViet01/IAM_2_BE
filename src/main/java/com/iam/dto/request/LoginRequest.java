package com.iam.dto.request; // Package chứa các DTO Request

import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class LoginRequest { // DTO dùng cho API Đăng nhập

    private String username; // Tên đăng nhập (có thể bỏ trống nếu người dùng nhập bằng email)
    private String email; // Địa chỉ email (dùng thay thế nếu không truyền username)
    private String password; // Mật khẩu dạng thô do người dùng nhập

    public String getUsernameOrEmail() { // Hàm tiện ích lấy định danh ưu tiên username trước, nếu trống thì lấy email
        if (username != null && !username.isBlank()) return username.trim(); // Trả về username đã cắt khoảng trắng 2 đầu
        if (email != null && !email.isBlank()) return email.trim(); // Trả về email đã cắt khoảng trắng 2 đầu
        return null; // Trả về null nếu cả hai đều trống
    }
}
