package com.iam.config; // Package chứa các lớp cấu hình

import com.iam.security.CustomPermissionEvaluator; // Bộ thẩm định quyền RBAC tùy chỉnh
import lombok.RequiredArgsConstructor; // Tự động tạo constructor cho biến final
import org.springframework.context.annotation.Bean; // Khai báo Spring Bean
import org.springframework.context.annotation.Configuration; // Đánh dấu lớp cấu hình
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler; // Bộ xử lý biểu thức phân quyền mặc định trên method
import org.springframework.security.access.expression.method.MethodSecurityExpressionHandler; // Interface xử lý biểu thức phân quyền
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity; // Kích hoạt bảo mật mức phương thức (@PreAuthorize)

@Configuration // Đánh dấu lớp cấu hình Spring
@EnableMethodSecurity(prePostEnabled = true) // Bật tính năng sử dụng @PreAuthorize và @PostAuthorize trên Controller/Service
@RequiredArgsConstructor // Inject customPermissionEvaluator qua constructor
public class MethodSecurityConfig {

    private final CustomPermissionEvaluator customPermissionEvaluator; // Bộ kiểm tra quyền hasPermission() tự viết

    @Bean // Đăng ký Bean xử lý biểu thức phân quyền để gắn CustomPermissionEvaluator vào Spring Security
    public MethodSecurityExpressionHandler methodSecurityExpressionHandler() {
        DefaultMethodSecurityExpressionHandler handler = new DefaultMethodSecurityExpressionHandler(); // Khởi tạo handler mặc định
        handler.setPermissionEvaluator(customPermissionEvaluator); // Gắn bộ thẩm định quyền tùy chỉnh vào handler
        return handler; // Trả về handler đã cấu hình
    }
}
