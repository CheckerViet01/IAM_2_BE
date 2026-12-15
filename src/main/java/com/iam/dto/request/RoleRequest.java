package com.iam.dto.request; // Package chứa các DTO Request

import jakarta.validation.constraints.NotBlank; // Kiểm tra không rỗng
import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class RoleRequest { // DTO dùng cho API tạo mới hoặc cập nhật Vai trò

    private String code; // Mã vai trò (tùy chọn, nếu bỏ trống sẽ tự sinh từ name)

    @NotBlank(message = "Tên vai trò không được để trống") // Bắt buộc nhập tên vai trò
    private String name; // Tên hiển thị của vai trò

    private String description; // Mô tả chi tiết vai trò

    public String getEffectiveCode() { // Chuẩn hóa mã vai trò thành chữ in hoa có tiền tố ROLE_
        if (code != null && !code.isBlank()) return code.trim().toUpperCase(); // Nếu có code thì viết hoa
        if (name != null && !name.isBlank()) { // Nếu không có code thì chuyển tên thành chữ hoa, thay ký tự đặc biệt bằng "_"
            String c = name.trim().toUpperCase().replaceAll("[^A-Z0-9_]+", "_");
            return c.startsWith("ROLE_") ? c : "ROLE_" + c; // Đảm bảo luôn bắt đầu bằng "ROLE_"
        }
        return "ROLE_CUSTOM"; // Giá trị dự phòng nếu tên trống
    }
}
