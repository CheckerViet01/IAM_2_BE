package com.iam.dto.request; // Package chứa các DTO Request

import jakarta.validation.constraints.NotEmpty; // Kiểm tra tập hợp không rỗng
import lombok.*; // Lombok

import java.util.Set; // Kiểu tập hợp Set

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class AssignRolesRequest { // DTO dùng cho API gán danh sách vai trò cho người dùng

    @NotEmpty(message = "Danh sách mã vai trò không được rỗng") // Bắt buộc phải có ít nhất 1 mã vai trò
    private Set<String> roleCodes; // Tập hợp mã vai trò cần gán (VD: ["USER", "USER_MANAGER"])
}
