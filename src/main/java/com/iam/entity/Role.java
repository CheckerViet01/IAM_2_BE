package com.iam.entity; // Package chứa các Entity

import jakarta.persistence.*; // Annotation JPA
import lombok.*; // Lombok
import org.hibernate.annotations.SQLDelete; // Xóa mềm
import org.hibernate.annotations.SQLRestriction; // Lọc bản ghi chưa xóa

import java.util.HashSet; // Tập hợp
import java.util.Set; // Interface Set

@Entity // Đánh dấu Entity
@Table(name = "roles") // Ánh xạ tới bảng "roles"
@SQLDelete(sql = "UPDATE roles SET deleted = 1 WHERE id = ?") // Khi gọi delete(), chuyển thành UPDATE deleted = 1
@SQLRestriction("deleted = 0") // Tự động lọc chỉ lấy các role chưa xóa mềm
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Role extends BaseEntity { // Kế thừa BaseEntity (deleted + Auditing)

    @Id // Khóa chính
    @GeneratedValue(strategy = GenerationType.IDENTITY) // Tự động tăng
    private Long id;

    @Column(name = "code", nullable = false, unique = true, length = 50) // Mã vai trò duy nhất (VD: SYSTEM_ADMIN, USER_MANAGER, USER)
    private String code;

    @Column(name = "name", nullable = false, length = 100) // Tên hiển thị của vai trò
    private String name;

    @Column(name = "description", length = 255) // Mô tả vai trò
    private String description;

    @Column(name = "is_system", nullable = false) // Đánh dấu vai trò mặc định hệ thống (true = không cho phép xóa)
    @Builder.Default
    private boolean system = false;

    @ManyToMany(fetch = FetchType.EAGER) // Quan hệ nhiều-nhiều với Permission, tải ngay (EAGER) để CustomPermissionEvaluator kiểm tra
    @JoinTable( // Bảng trung gian role_permissions
            name = "role_permissions",
            joinColumns = @JoinColumn(name = "role_id"),
            inverseJoinColumns = @JoinColumn(name = "permission_id")
    )
    @Builder.Default
    private Set<Permission> permissions = new HashSet<>(); // Tập hợp các quyền thuộc vai trò này
}
