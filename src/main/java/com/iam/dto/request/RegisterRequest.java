package com.iam.dto.request; // Package chứa các DTO Request

import jakarta.validation.constraints.Email; // Kiểm tra đúng định dạng email
import jakarta.validation.constraints.NotBlank; // Kiểm tra chuỗi không rỗng
import jakarta.validation.constraints.Size; // Kiểm tra độ dài chuỗi
import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class RegisterRequest { // DTO dùng cho API Đăng ký tài khoản mới

    private String username; // Tên đăng nhập (không bắt buộc trên form FE)

    @NotBlank(message = "Email không được để trống") // Bắt buộc nhập email
    @Email(message = "Email không đúng định dạng") // Kiểm tra định dạng email chuẩn
    private String email; // Địa chỉ email đăng ký

    @NotBlank(message = "Mật khẩu không được để trống") // Bắt buộc nhập mật khẩu
    @Size(min = 6, message = "Mật khẩu tối thiểu 6 ký tự") // Mật khẩu tối thiểu 6 ký tự
    private String password; // Mật khẩu đăng ký

    private String fullName; // Họ và tên người dùng

    private String phoneNumber; // Số điện thoại liên hệ

    public String getEffectiveUsername() { // Lấy username hợp lệ để lưu vào DB
        if (username != null && !username.isBlank()) { // Nếu client có truyền username
            return username.trim(); // Dùng username đã cắt khoảng trắng
        }
        if (email != null && !email.isBlank()) { // Nếu không truyền username thì dùng email làm username
            return email.trim(); // Trả về email
        }
        return "user_" + System.currentTimeMillis(); // Dự phòng sinh username ngẫu nhiên theo thời gian nếu cả hai rỗng
    }
}
