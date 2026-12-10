package com.iam.dto.response; // Package chứa các DTO Response

import com.fasterxml.jackson.annotation.JsonProperty; // Đặt tên trường tùy chỉnh khi xuất ra JSON
import lombok.*; // Lombok

import java.time.LocalDateTime; // Kiểu ngày giờ
import java.util.Set; // Tập hợp Set

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class UserResponse { // DTO trả về thông tin chi tiết của một Người dùng (đã ẩn passwordHash)

    private Long id; // ID người dùng
    private String username; // Tên đăng nhập
    private String email; // Địa chỉ email
    private String fullName; // Họ và tên
    private String phoneNumber; // Số điện thoại
    private String avatarUrl; // Đường dẫn ảnh đại diện
    private String keycloakId; // UUID tương ứng trên Keycloak (nếu có)
    private String authProvider; // Nguồn xác thực ("LOCAL" hoặc "KEYCLOAK")
    private boolean locked; // Trạng thái khóa tài khoản
    private boolean enabled; // Trạng thái kích hoạt
    private LocalDateTime lastLoginAt; // Thời điểm đăng nhập gần nhất
    private Set<RoleResponse> roles; // Tập hợp các vai trò được gán cho user
    private LocalDateTime createdAt; // Thời điểm tạo (Auditing)
    private String createdBy; // Người tạo (AuditorAware)
    private LocalDateTime updatedAt; // Thời điểm cập nhật cuối (Auditing)
    private String updatedBy; // Người cập nhật cuối (AuditorAware)

    @JsonProperty("isLocked") // Xuất thêm key "isLocked" trong JSON để khớp với Frontend Angular
    public boolean getIsLocked() {
        return locked; // Trả về giá trị locked
    }

    @JsonProperty("isActive") // Xuất thêm key "isActive" trong JSON để khớp với Frontend Angular
    public boolean getIsActive() {
        return enabled; // Trả về giá trị enabled
    }
}
