package com.iam.repository; // Package chứa các Repository

import com.iam.entity.RefreshToken; // Entity RefreshToken
import org.springframework.data.jpa.repository.JpaRepository; // CRUD chuẩn JPA
import org.springframework.stereotype.Repository; // Đánh dấu Repository

import java.util.Optional; // Optional

@Repository // Đăng ký Bean Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    Optional<RefreshToken> findByTokenAndRevokedFalse(String token); // Tìm Refresh Token hợp lệ (chưa bị thu hồi khi logout)

    void deleteByUserId(Long userId); // Xóa toàn bộ Refresh Token của 1 user theo userId
}
