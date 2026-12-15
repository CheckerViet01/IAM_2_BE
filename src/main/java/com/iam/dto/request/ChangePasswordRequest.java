package com.iam.dto.request; // Package chứa các DTO Request

import jakarta.validation.constraints.NotBlank; // Kiểm tra chuỗi không null và không toàn khoảng trắng
import jakarta.validation.constraints.Size; // Kiểm tra độ dài chuỗi
import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class ChangePasswordRequest { // DTO dùng cho API User tự đổi mật khẩu

    @NotBlank(message = "Mật khẩu cũ không được để trống") // Bắt buộc nhập mật khẩu hiện tại để đối chiếu
    private String oldPassword; // Mật khẩu cũ của người dùng

    @NotBlank(message = "Mật khẩu mới không được để trống") // Bắt buộc nhập mật khẩu mới
    @Size(min = 6, message = "Mật khẩu tối thiểu 6 ký tự") // Yêu cầu mật khẩu mới dài tối thiểu 6 ký tự
    private String newPassword; // Mật khẩu mới muốn đổi sang
}
