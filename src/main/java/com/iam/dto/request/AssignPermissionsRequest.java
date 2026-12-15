package com.iam.dto.request; // Package chứa các lớp DTO nhận dữ liệu Request từ Client

import jakarta.validation.constraints.NotEmpty; // Annotation kiểm tra tập hợp không được rỗng
import lombok.*; // Thư viện Lombok tự động sinh Getter, Setter, Constructor, Builder

import java.util.Set; // Kiểu tập hợp không chứa phần tử trùng lặp

@Getter // Tự động sinh các hàm get...()
@Setter // Tự động sinh các hàm set...()
@NoArgsConstructor // Tự động sinh constructor không tham số (cần cho Jackson parse JSON)
@AllArgsConstructor // Tự động sinh constructor đầy đủ tham số
@Builder // Hỗ trợ khởi tạo đối tượng theo Builder Pattern
public class AssignPermissionsRequest { // DTO dùng cho API gán danh sách quyền cho vai trò

    @NotEmpty(message = "Danh sách mã quyền không được rỗng") // Bắt buộc phải truyền ít nhất 1 mã quyền
    private Set<String> permissionCodes; // Tập hợp các mã quyền cần gán (VD: ["USER:READ", "USER:CREATE"])
}
