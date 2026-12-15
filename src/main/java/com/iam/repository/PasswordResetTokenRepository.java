package com.iam.repository; // Package chứa các Repository

import com.iam.entity.PasswordResetToken; // Entity PasswordResetToken (lưu OTP Quên mật khẩu & 2FA)
import org.springframework.data.jpa.repository.JpaRepository; // CRUD chuẩn JPA
import org.springframework.stereotype.Repository; // Đánh dấu Repository

import java.util.Optional; // Optional

@Repository // Đăng ký Bean Repository
public interface PasswordResetTokenRepository extends JpaRepository<PasswordResetToken, Long> {

    Optional<PasswordResetToken> findByTokenAndUsedFalse(String token); // Tìm mã OTP theo chuỗi định danh và chưa từng được sử dụng
}
