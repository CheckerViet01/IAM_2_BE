package com.iam.repository; // Package chứa các Repository

import com.iam.entity.Permission; // Entity Permission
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
public interface PermissionRepository extends JpaRepository<Permission, Long> {

    Optional<Permission> findByCode(String code); // Tìm quyền theo mã code (VD: "USER:READ")

    boolean existsByCode(String code); // Kiểm tra mã quyền đã tồn tại chưa

    List<Permission> findByCodeIn(Collection<String> codes); // Lấy danh sách quyền theo tập mã code

    // Tìm kiếm quyền theo code, tên hoặc tài nguyên (resource) kết hợp phân trang
    @Query("SELECT p FROM Permission p WHERE " +
           "(:keyword IS NULL OR :keyword = '' OR " +
           "LOWER(p.code) LIKE LOWER(CONCAT('%', :keyword, '%')) OR " +
           "LOWER(p.name) LIKE LOWER(CONCAT('%', :keyword, '%')) OR " +
           "LOWER(p.resource) LIKE LOWER(CONCAT('%', :keyword, '%')))")
    Page<Permission> searchPermissions(@Param("keyword") String keyword, Pageable pageable);
}
