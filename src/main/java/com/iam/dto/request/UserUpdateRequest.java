package com.iam.dto.request; // Package chứa các DTO Request

import lombok.*; // Lombok

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class UserUpdateRequest { // DTO dùng cho Admin cập nhật thông tin người dùng

    private String fullName; // Họ và tên mới

    private String phoneNumber; // Số điện thoại mới

    private String avatarUrl; // Đường dẫn ảnh đại diện mới
}
