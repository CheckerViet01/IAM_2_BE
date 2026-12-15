package com.iam.entity; // Package chứa các Entity

import jakarta.persistence.*; // Annotation JPA
import lombok.*; // Lombok
import org.hibernate.annotations.SQLDelete; // Xóa mềm
import org.hibernate.annotations.SQLRestriction; // Lọc bản ghi chưa xóa

@Entity // Đánh dấu Entity
@Table(name = "permissions") // Ánh xạ tới bảng "permissions"
@SQLDelete(sql = "UPDATE permissions SET deleted = 1 WHERE id = ?") // Chuyển lệnh xóa thành UPDATE deleted = 1
@SQLRestriction("deleted = 0") // Tự động lọc bản ghi chưa xóa mềm
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Permission extends BaseEntity { // Kế thừa BaseEntity (deleted + Auditing)

    @Id // Khóa chính
    @GeneratedValue(strategy = GenerationType.IDENTITY) // Tự động tăng
    private Long id;

    @Column(name = "code", nullable = false, unique = true, length = 50) // Mã quyền duy nhất chuẩn RESOURCE:ACTION (VD: USER:READ)
    private String code;

    @Column(name = "name", nullable = false, length = 100) // Tên hiển thị của quyền
    private String name;

    @Column(name = "resource", nullable = false, length = 50) // Tên tài nguyên (VD: USER, ROLE, PERMISSION)
    private String resource;

    @Column(name = "action", nullable = false, length = 50) // Hành động (VD: READ, CREATE, UPDATE, DELETE)
    private String action;

    @Column(name = "description", length = 255) // Mô tả chi tiết quyền
    private String description;
}
