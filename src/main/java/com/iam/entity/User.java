package com.iam.entity; // Package chứa các Entity

import jakarta.persistence.*; // Các annotation JPA (@Entity, @Table, @Column, @ManyToMany...)
import lombok.*; // Lombok sinh getter, setter, builder, constructor
import org.hibernate.annotations.SQLDelete; // Ghi đè câu lệnh DELETE mặc định thành UPDATE xóa mềm
import org.hibernate.annotations.SQLRestriction; // Tự động thêm điều kiện WHERE lọc bỏ bản ghi đã xóa mềm

import java.time.LocalDateTime; // Kiểu ngày giờ
import java.util.HashSet; // Tập hợp
import java.util.Set; // Interface Set

@Entity // Đánh dấu là Entity ánh xạ bảng SQL Server
@Table(name = "users") // Ánh xạ tới bảng "users"
@SQLDelete(sql = "UPDATE users SET deleted = 1 WHERE id = ?") // Khi gọi userRepository.delete(user), Hibernate chạy UPDATE deleted = 1 thay vì DELETE
@SQLRestriction("deleted = 0") // Mọi câu SELECT (findAll, findById, searchUsers...) tự động thêm AND deleted = 0
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class User extends BaseEntity { // Kế thừa BaseEntity (deleted, createdAt, createdBy, updatedAt, updatedBy)

    @Id // Khóa chính
    @GeneratedValue(strategy = GenerationType.IDENTITY) // Tự động tăng (IDENTITY trong SQL Server)
    private Long id;

    @Column(name = "username", nullable = false, unique = true, length = 100) // Tên đăng nhập duy nhất, không được null
    private String username;

    @Column(name = "email", nullable = false, unique = true, length = 150) // Email duy nhất, không được null
    private String email;

    @Column(name = "password_hash") // Lưu chuỗi mật khẩu đã băm BCrypt (có thể null nếu đăng ký từ Keycloak)
    private String passwordHash;

    @Column(name = "full_name", length = 150) // Họ và tên hiển thị
    private String fullName;

    @Column(name = "phone_number", length = 20) // Số điện thoại
    private String phoneNumber;

    @Column(name = "avatar_url", length = 255) // Đường dẫn ảnh đại diện hiện tại
    private String avatarUrl;

    @Column(name = "keycloak_id", length = 100) // Lưu UUID của user tương ứng trên Keycloak Server
    private String keycloakId;

    @Column(name = "auth_provider", nullable = false, length = 50) // Nguồn xác thực: "LOCAL" (Self-IDP) hoặc "KEYCLOAK"
    @Builder.Default
    private String authProvider = "LOCAL";

    @Column(name = "is_locked", nullable = false) // Cờ khóa tài khoản (true = bị Admin khóa)
    @Builder.Default
    private boolean locked = false;

    @Column(name = "is_enabled", nullable = false) // Cờ kích hoạt tài khoản
    @Builder.Default
    private boolean enabled = true;

    @Column(name = "two_factor_enabled", nullable = false) // Cờ bật/tắt xác thực 2 bước (2FA OTP qua Email)
    @Builder.Default
    private boolean twoFactorEnabled = false;

    @Column(name = "last_login_at") // Thời điểm đăng nhập gần nhất
    private LocalDateTime lastLoginAt;

    @ManyToMany(fetch = FetchType.EAGER) // Quan hệ nhiều-nhiều với Role, tải ngay (EAGER) để lấy quyền khi xác thực
    @JoinTable( // Bảng trung gian user_roles
            name = "user_roles",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id")
    )
    @Builder.Default
    private Set<Role> roles = new HashSet<>(); // Tập hợp các vai trò của User
}
