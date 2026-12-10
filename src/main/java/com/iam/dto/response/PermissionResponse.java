package com.iam.dto.response; // Package chứa các DTO Response

import lombok.*; // Lombok

import java.time.LocalDateTime; // Kiểu ngày giờ

@Getter // Sinh getter
@Setter // Sinh setter
@NoArgsConstructor // Sinh constructor rỗng
@AllArgsConstructor // Sinh constructor đầy đủ tham số
@Builder // Sinh Builder
public class PermissionResponse { // DTO trả về thông tin chi tiết của một Quyền (Permission)

    private Long id; // ID quyền
    private String code; // Mã quyền chuẩn (VD: USER:READ)
    private String name; // Tên hiển thị của quyền
    private String resource; // Tài nguyên áp dụng (VD: USER, ROLE, PERMISSION)
    private String action; // Hành động (VD: READ, CREATE, UPDATE, DELETE)
    private String description; // Mô tả chi tiết
    private LocalDateTime createdAt; // Thời điểm tạo (Auditing)
    private String createdBy; // Người tạo (AuditorAware)
    private LocalDateTime updatedAt; // Thời điểm cập nhật cuối (Auditing)
    private String updatedBy; // Người cập nhật cuối (AuditorAware)
}
