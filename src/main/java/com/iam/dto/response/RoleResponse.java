package com.iam.dto.response; // Package chứa các DTO Response

import lombok.*; // Lombok

import java.time.LocalDateTime; // Kiểu ngày giờ
import java.util.Set; // Tập hợp Set

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class RoleResponse { // DTO trả về thông tin chi tiết của một Vai trò (Role)

    private Long id; // ID vai trò
    private String code; // Mã vai trò (VD: SYSTEM_ADMIN, USER_MANAGER, USER)
    private String name; // Tên hiển thị của vai trò
    private String description; // Mô tả vai trò
    private boolean system; // Cờ đánh dấu vai trò mặc định hệ thống (không thể xóa)
    private Set<PermissionResponse> permissions; // Tập hợp các quyền gắn với vai trò này
    private LocalDateTime createdAt; // Thời điểm tạo (Auditing)
    private String createdBy; // Người tạo (AuditorAware)
    private LocalDateTime updatedAt; // Thời điểm sửa cuối (Auditing)
    private String updatedBy; // Người sửa cuối (AuditorAware)
}
