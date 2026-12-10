package com.iam.repository; // Package chứa các Repository

import com.iam.entity.Avatar; // Entity Avatar
import org.springframework.data.jpa.repository.JpaRepository; // CRUD chuẩn JPA
import org.springframework.data.jpa.repository.Modifying; // Đánh dấu câu query làm thay đổi dữ liệu (UPDATE/DELETE)
import org.springframework.data.jpa.repository.Query; // Truy vấn JPQL
import org.springframework.data.repository.query.Param; // Tham số JPQL
import org.springframework.stereotype.Repository; // Đánh dấu Repository

import java.util.List; // Danh sách

@Repository // Đăng ký Bean Repository
public interface AvatarRepository extends JpaRepository<Avatar, Long> {

    // Lấy toàn bộ lịch sử ảnh chưa bị xóa của user, sắp xếp ảnh mới tải lên đứng đầu
    List<Avatar> findByUserIdAndDeletedFalseOrderByUploadedAtDesc(Long userId);

    @Modifying // Bắt buộc phải có khi viết câu UPDATE bằng @Query
    @Query("UPDATE Avatar a SET a.current = false WHERE a.userId = :userId") // Đặt tất cả ảnh cũ của user thành không phải ảnh hiện tại
    void resetCurrentAvatars(@Param("userId") Long userId);
}
