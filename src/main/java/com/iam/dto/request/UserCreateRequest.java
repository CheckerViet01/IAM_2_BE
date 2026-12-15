package com.iam.dto.request; // Package chứa các DTO Request

import jakarta.validation.constraints.Email; // Kiểm tra định dạng email
import jakarta.validation.constraints.NotBlank; // Kiểm tra không rỗng
import jakarta.validation.constraints.Size; // Kiểm tra độ dài
import lombok.*; // Lombok

import java.util.Set; // Tập hợp Set

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class UserCreateRequest { // DTO dùng cho Admin tạo mới người dùng

    private String username; // Tên đăng nhập (lấy email nếu bỏ trống)

    @NotBlank(message = "Email không được để trống") // Bắt buộc nhập email
    @Email(message = "Email không đúng định dạng") // Đúng định dạng email
    private String email; // Địa chỉ email

    @NotBlank(message = "Mật khẩu không được để trống") // Bắt buộc nhập mật khẩu
    @Size(min = 6, message = "Mật khẩu tối thiểu 6 ký tự") // Tối thiểu 6 ký tự
    private String password; // Mật khẩu khởi tạo

    private String fullName; // Họ và tên

    private String phoneNumber; // Số điện thoại

    private Set<String> roleCodes; // Danh sách mã vai trò (tên field chuẩn)

    private Set<String> roles; // Danh sách mã vai trò (hỗ trợ tên field "roles" từ Frontend)

    public String getEffectiveUsername() { // Lấy username hợp lệ
        return (username != null && !username.isBlank()) ? username.trim() : (email != null ? email.trim() : "");
    }

    public Set<String> getEffectiveRoleCodes() { // Lấy danh sách mã vai trò từ roleCodes hoặc roles
        if (roleCodes != null && !roleCodes.isEmpty()) return roleCodes;
        if (roles != null && !roles.isEmpty()) return roles;
        return Set.of(); // Trả về tập rỗng nếu không chọn vai trò nào
    }
}
