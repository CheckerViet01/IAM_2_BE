package com.iam.repository; // Package chứa các Repository giao tiếp Database qua Spring Data JPA

import com.iam.entity.User; // Entity User
import org.springframework.data.domain.Page; // Kết quả phân trang
import org.springframework.data.domain.Pageable; // Thông tin số trang, kích thước trang, sắp xếp
import org.springframework.data.jpa.repository.JpaRepository; // Interface CRUD chuẩn của Spring Data JPA
import org.springframework.data.jpa.repository.Query; // Viết câu truy vấn JPQL tùy chỉnh
import org.springframework.data.repository.query.Param; // Gắn tham số vào câu JPQL
import org.springframework.stereotype.Repository; // Đánh dấu tầng Repository

import java.util.Optional; // Kiểu trả về có thể rỗng

@Repository // Đăng ký Bean Repository
public interface UserRepository extends JpaRepository<User, Long> { // Kế thừa các hàm CRUD sẵn có cho bảng users (khóa chính Long)

    Optional<User> findByUsername(String username); // Tìm user theo tên đăng nhập (tự động lọc deleted = 0)

    Optional<User> findByEmail(String email); // Tìm user theo email

    Optional<User> findByKeycloakId(String keycloakId); // Tìm user theo UUID của Keycloak

    boolean existsByUsername(String username); // Kiểm tra username đã tồn tại chưa

    boolean existsByEmail(String email); // Kiểm tra email đã tồn tại chưa

    // Tìm kiếm user theo từ khóa (không phân biệt hoa thường) trên username, email, fullName kết hợp phân trang
    @Query("SELECT u FROM User u WHERE " +
           "(:keyword IS NULL OR :keyword = '' OR " +
           "LOWER(u.username) LIKE LOWER(CONCAT('%', :keyword, '%')) OR " +
           "LOWER(u.email) LIKE LOWER(CONCAT('%', :keyword, '%')) OR " +
           "LOWER(u.fullName) LIKE LOWER(CONCAT('%', :keyword, '%')))")
    Page<User> searchUsers(@Param("keyword") String keyword, Pageable pageable);
}
