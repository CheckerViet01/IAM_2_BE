package com.iam.entity; // Package chứa các Entity

import jakarta.persistence.*; // Annotation JPA
import lombok.*; // Lombok
import org.hibernate.annotations.SQLDelete; // Xóa mềm
import org.hibernate.annotations.SQLRestriction; // Lọc bản ghi chưa xóa

import java.time.LocalDateTime; // Kiểu ngày giờ

@Entity // Đánh dấu Entity
@Table(name = "password_reset_tokens") // Ánh xạ tới bảng "password_reset_tokens" (lưu mã OTP Quên mật khẩu và 2FA)
@SQLDelete(sql = "UPDATE password_reset_tokens SET deleted = 1 WHERE id = ?") // Xóa mềm
@SQLRestriction("deleted = 0") // Chỉ lấy bản ghi chưa xóa
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class PasswordResetToken extends BaseEntity { // Kế thừa BaseEntity

    @Id // Khóa chính
    @GeneratedValue(strategy = GenerationType.IDENTITY) // Tự động tăng
    private Long id;

    @Column(name = "user_id", nullable = false) // ID của người dùng nhận mã OTP
    private Long userId;

    @Column(name = "token", nullable = false, length = 255) // Chuỗi định danh OTP (VD: "FORGOT:1:123456" hoặc "2FA_LOGIN:1:654321")
    private String token;

    @Column(name = "expires_at", nullable = false) // Thời điểm hết hạn mã OTP (mặc định 5 phút)
    private LocalDateTime expiresAt;

    @Column(name = "is_used", nullable = false) // Đánh dấu mã đã sử dụng chưa (true = không dùng lại được nữa)
    @Builder.Default
    private boolean used = false;
}
