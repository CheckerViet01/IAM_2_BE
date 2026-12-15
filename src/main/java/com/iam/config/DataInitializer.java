package com.iam.config; // Package chứa các lớp cấu hình

import com.iam.entity.Role; // Entity vai trò
import com.iam.entity.User; // Entity người dùng
import com.iam.repository.RoleRepository; // Repository truy vấn bảng roles
import com.iam.repository.UserRepository; // Repository truy vấn bảng users
import lombok.RequiredArgsConstructor; // Tự động inject các biến final
import lombok.extern.slf4j.Slf4j; // Hỗ trợ ghi log với biến log
import org.springframework.boot.CommandLineRunner; // Interface chạy tự động ngay sau khi ứng dụng Spring Boot khởi động xong
import org.springframework.security.crypto.password.PasswordEncoder; // Bộ mã hóa mật khẩu BCrypt
import org.springframework.stereotype.Component; // Đánh dấu lớp là một Spring Bean
import org.springframework.transaction.annotation.Transactional; // Đảm bảo toàn vẹn giao dịch DB

import java.util.HashSet; // Tập hợp không trùng lặp
import java.util.List; // Danh sách
import java.util.Optional; // Đối tượng bọc giá trị có thể null
import java.util.Set; // Interface tập hợp

/**
 * Khởi tạo dữ liệu người dùng ban đầu theo yêu cầu đề bài mục 9:
 * - Tạo tài khoản Quản trị hệ thống (SYSTEM_ADMIN)
 * - Tự động đồng bộ tài khoản test có sẵn từ Keycloak vào DB IAM
 */
@Component // Đăng ký Bean để Spring tự động gọi khi khởi chạy
@RequiredArgsConstructor // Inject các repository và passwordEncoder
@Slf4j // Kích hoạt logger
public class DataInitializer implements CommandLineRunner {

    private final UserRepository userRepository; // Repository thao tác bảng users
    private final RoleRepository roleRepository; // Repository thao tác bảng roles
    private final PasswordEncoder passwordEncoder; // Bộ mã hóa BCrypt

    @Override // Phương thức tự động thực thi khi app khởi động
    @Transactional // Bọc trong transaction để đảm bảo lưu dữ liệu đồng bộ
    public void run(String... args) {
        log.info("Checking initial system administrator data..."); // Ghi log bắt đầu kiểm tra dữ liệu khởi tạo

        // Lấy danh sách Roles hệ thống mặc định từ DB (SYSTEM_ADMIN và USER_MANAGER)
        List<Role> systemRoles = roleRepository.findByCodeIn(List.of("SYSTEM_ADMIN", "USER_MANAGER"));
        Set<Role> adminRoles = new HashSet<>(systemRoles); // Chuyển sang Set để gán cho User

        // 1. Tạo tài khoản admin mặc định cho Self-IDP nếu chưa có trong DB
        if (!userRepository.existsByUsername("admin")) {
            User admin = User.builder()
                    .username("admin") // Tên đăng nhập mặc định
                    .email("admin@iam.com") // Email mặc định
                    .passwordHash(passwordEncoder.encode("Admin@123")) // Mã hóa mật khẩu mặc định bằng BCrypt
                    .fullName("Quản trị viên Hệ thống") // Họ tên hiển thị
                    .phoneNumber("0988888888") // Số điện thoại
                    .authProvider("LOCAL") // Đánh dấu tài khoản nội bộ Self-IDP
                    .locked(false) // Không bị khóa
                    .enabled(true) // Đang kích hoạt
                    .roles(adminRoles) // Gán toàn bộ vai trò quản trị hệ thống
                    .build();

            userRepository.save(admin); // Lưu tài khoản admin vào SQL Server
            log.info("Initialized default Self-IDP admin account: username='admin', password='Admin@123'"); // Ghi log thông báo
        }

        // 2. Đồng bộ user test có sẵn trên Keycloak ("testuser2026@gmail.com") vào DB IAM nếu chưa có
        Optional<User> keycloakUser = userRepository.findByUsername("testuser2026@gmail.com");
        if (keycloakUser.isEmpty()) {
            User syncUser = User.builder()
                    .username("testuser2026@gmail.com") // Username khớp với Keycloak
                    .email("testuser2026@gmail.com") // Email khớp với Keycloak
                    .fullName("Keycloak Test User") // Họ tên
                    .keycloakId("ed66b86e-584c-4515-b918-fd6983610209") // UUID của user trên Keycloak
                    .authProvider("KEYCLOAK") // Đánh dấu tài khoản đến từ Keycloak
                    .locked(false) // Không bị khóa
                    .enabled(true) // Đang kích hoạt
                    .roles(adminRoles) // Gán quyền SYSTEM_ADMIN & USER_MANAGER
                    .build();

            userRepository.save(syncUser); // Lưu vào DB để vượt qua kiểm tra của UserExistenceFilter
            log.info("Synchronized existing Keycloak user 'testuser2026@gmail.com' into IAM database with SYSTEM_ADMIN role"); // Ghi log
        }
    }
}
