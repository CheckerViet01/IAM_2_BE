package com.iam.security; // Package chứa các thành phần bảo mật

import org.springframework.data.domain.AuditorAware; // Interface của Spring Data JPA để cung cấp tên người thực hiện thao tác DB
import org.springframework.security.authentication.AnonymousAuthenticationToken; // Token đại diện cho người dùng chưa đăng nhập
import org.springframework.security.core.Authentication; // Thông tin người dùng hiện tại
import org.springframework.security.core.context.SecurityContextHolder; // Nơi lưu thông tin xác thực của Request hiện tại
import org.springframework.stereotype.Component; // Đăng ký Bean

import java.util.Optional; // Kiểu trả về Optional

@Component // Đăng ký Bean
public class SecurityAuditorAware implements AuditorAware<String> {

    @Override // Spring Data JPA tự động gọi hàm này mỗi khi save() (INSERT hoặc UPDATE) Entity kế thừa BaseEntity
    public Optional<String> getCurrentAuditor() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication(); // Lấy thông tin người dùng đang đăng nhập

        if (authentication == null || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) { // Nếu chưa đăng nhập (lúc khởi tạo app hoặc tự đăng ký)
            return Optional.of("SYSTEM"); // Ghi nhận người thực hiện là "SYSTEM"
        }

        String username = authentication.getName(); // Lấy username/email của người đang gọi API
        // Trả về username để JPA tự động điền vào cột created_by / updated_by
        return Optional.ofNullable(username != null && !username.isBlank() ? username : "SYSTEM");
    }
}
