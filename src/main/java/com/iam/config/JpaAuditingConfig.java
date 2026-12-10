package com.iam.config; // Package chứa các lớp cấu hình

import com.iam.security.SecurityAuditorAware; // Lớp lấy thông tin người dùng hiện tại cho JPA Auditing
import org.springframework.context.annotation.Bean; // Khai báo Spring Bean
import org.springframework.context.annotation.Configuration; // Đánh dấu lớp cấu hình
import org.springframework.data.domain.AuditorAware; // Interface chuẩn của Spring Data JPA để cung cấp Auditor
import org.springframework.data.jpa.repository.config.EnableJpaAuditing; // Kích hoạt tính năng tự động ghi nhận người tạo/sửa và thời gian

@Configuration // Đánh dấu lớp cấu hình Spring
@EnableJpaAuditing(auditorAwareRef = "auditorAware") // Bật JPA Auditing và trỏ tới Bean có tên "auditorAware"
public class JpaAuditingConfig {

    @Bean // Đăng ký Bean "auditorAware" để Spring Data JPA tự động gọi khi insert/update Entity
    public AuditorAware<String> auditorAware() {
        return new SecurityAuditorAware(); // Trả về instance của SecurityAuditorAware
    }
}
