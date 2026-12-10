package com.iam.config; // Package chứa các lớp cấu hình

import org.springframework.context.annotation.Configuration; // Đánh dấu lớp cấu hình
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry; // Đăng ký đường dẫn phục vụ tài nguyên tĩnh
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer; // Interface tùy chỉnh cấu hình Spring MVC

import java.io.File; // Lớp thao tác file
import java.nio.file.Paths; // Lớp thao tác đường dẫn NIO

@Configuration // Đánh dấu lớp cấu hình Spring
public class WebConfig implements WebMvcConfigurer {

    @Override // Ghi đè phương thức cấu hình tài nguyên tĩnh (ảnh upload)
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        String uploadDir = Paths.get("uploads").toAbsolutePath().normalize().toUri().toString(); // Lấy đường dẫn tuyệt đối dạng URI tới thư mục "uploads"
        if (!uploadDir.endsWith("/")) { // Đảm bảo đường dẫn kết thúc bằng dấu "/"
            uploadDir += "/";
        }
        registry.addResourceHandler("/uploads/**") // Khi trình duyệt gọi URL bắt đầu bằng /uploads/...
                .addResourceLocations(uploadDir); // Trả về file vật lý tương ứng trong thư mục uploads/ trên ổ đĩa
    }
}
