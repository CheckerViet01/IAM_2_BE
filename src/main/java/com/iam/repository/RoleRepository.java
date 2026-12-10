package com.iam.repository; // Package chứa các Repository

import com.iam.entity.Role; // Entity Role
import org.springframework.data.domain.Page; // Kết quả phân trang
import org.springframework.data.domain.Pageable; // Tham số phân trang
import org.springframework.data.jpa.repository.JpaRepository; // CRUD chuẩn JPA
import org.springframework.data.jpa.repository.Query; // Truy vấn JPQL
import org.springframework.data.repository.query.Param; // Tham số JPQL
import org.springframework.stereotype.Repository; // Đánh dấu Repository

import java.util.Collection; // Tập hợp
import java.util.List; // Danh sách
import java.util.Optional; // Optional

@Repository // Đăng ký Bean Repository
public interface RoleRepository extends JpaRepository<Role, Long> {

    Optional<Role> findByCode(String code); // Tìm vai trò theo mã code (VD: "USER", "SYSTEM_ADMIN")

    boolean existsByCode(String code); // Kiểm tra mã vai trò đã tồn tại chưa

    List<Role> findByCodeIn(Collection<String> codes); // Lấy danh sách các vai trò khớp với tập mã code truyền vào

    // Tìm kiếm vai trò theo mã code hoặc tên kết hợp phân trang
    @Query("SELECT r FROM Role r WHERE " +
           "(:keyword IS NULL OR :keyword = '' OR " +
           "LOWER(r.code) LIKE LOWER(CONCAT('%', :keyword, '%')) OR " +
           "LOWER(r.name) LIKE LOWER(CONCAT('%', :keyword, '%')))")
    Page<Role> searchRoles(@Param("keyword") String keyword, Pageable pageable);
}
