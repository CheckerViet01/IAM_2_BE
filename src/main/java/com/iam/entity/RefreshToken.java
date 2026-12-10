package com.iam.entity; // Package chứa các Entity

import jakarta.persistence.*; // Annotation JPA
import lombok.*; // Lombok
import org.hibernate.annotations.SQLDelete; // Xóa mềm
import org.hibernate.annotations.SQLRestriction; // Lọc bản ghi chưa xóa

import java.time.LocalDateTime; // Kiểu ngày giờ

@Entity // Đánh dấu Entity
@Table(name = "refresh_tokens") // Ánh xạ tới bảng "refresh_tokens" (dùng cho chế độ Self-IDP)
@SQLDelete(sql = "UPDATE refresh_tokens SET deleted = 1 WHERE id = ?") // Xóa mềm
@SQLRestriction("deleted = 0") // Chỉ lấy token chưa bị xóa
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RefreshToken extends BaseEntity { // Kế thừa BaseEntity

    @Id // Khóa chính
    @GeneratedValue(strategy = GenerationType.IDENTITY) // Tự động tăng
    private Long id;

    @Column(name = "user_id", nullable = false) // ID của người dùng sở hữu Refresh Token
    private Long userId;

    @Column(name = "token", nullable = false, length = 500) // Chuỗi JWT Refresh Token
    private String token;

    @Column(name = "expires_at", nullable = false) // Thời điểm hết hạn (mặc định 7 ngày)
    private LocalDateTime expiresAt;

    @Column(name = "is_revoked", nullable = false) // Cờ thu hồi (true = đã đăng xuất, không được dùng để refresh nữa)
    @Builder.Default
    private boolean revoked = false;

    @Column(name = "device_info", length = 255) // Thông tin thiết bị (tùy chọn)
    private String deviceInfo;

    @Column(name = "ip_address", length = 50) // Địa chỉ IP (tùy chọn)
    private String ipAddress;
}
