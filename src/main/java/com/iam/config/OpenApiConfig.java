package com.iam.config; // Package chứa các lớp cấu hình

import io.swagger.v3.oas.models.Components; // Chứa các thành phần tái sử dụng trong OpenAPI (như SecurityScheme)
import io.swagger.v3.oas.models.OpenAPI; // Đối tượng gốc cấu hình tài liệu Swagger/OpenAPI 3
import io.swagger.v3.oas.models.info.Contact; // Thông tin liên hệ
import io.swagger.v3.oas.models.info.Info; // Thông tin chung của API (tiêu đề, mô tả, phiên bản)
import io.swagger.v3.oas.models.info.License; // Thông tin giấy phép
import io.swagger.v3.oas.models.security.SecurityRequirement; // Yêu cầu bảo mật áp dụng cho các API trên Swagger
import io.swagger.v3.oas.models.security.SecurityScheme; // Định nghĩa cơ chế xác thực (Bearer JWT)
import org.springframework.context.annotation.Bean; // Khai báo Spring Bean
import org.springframework.context.annotation.Configuration; // Đánh dấu lớp cấu hình

@Configuration // Đánh dấu lớp cấu hình Spring
public class OpenApiConfig {

    @Bean // Đăng ký Bean OpenAPI để Springdoc tự động sinh giao diện Swagger UI tại /swagger-ui.html
    public OpenAPI customOpenAPI() {
        final String securitySchemeName = "bearerAuth"; // Đặt tên cho cơ chế xác thực Bearer Token

        return new OpenAPI()
                .info(new Info() // Thiết lập thông tin hiển thị ở đầu trang Swagger UI
                        .title("IAM Service 2 - API Documentation") // Tiêu đề tài liệu API
                        .description("Tài liệu API hệ thống Identity & Access Management (IAM Service 2) hỗ trợ kiến trúc Dual-IDP (Keycloak & Self-IDP), Dynamic RBAC, Soft Delete và Auditing.") // Mô tả hệ thống
                        .version("2.0.0") // Phiên bản API
                        .contact(new Contact().name("Đội ngũ phát triển IAM").email("dev@iam.com")) // Thông tin liên hệ
                        .license(new License().name("Apache 2.0").url("https://springdoc.org"))) // Giấy phép
                .addSecurityItem(new SecurityRequirement().addList(securitySchemeName)) // Áp dụng yêu cầu bearerAuth mặc định cho toàn bộ API trên Swagger
                .components(new Components()
                        .addSecuritySchemes(securitySchemeName, // Đăng ký nút "Authorize" nhập Bearer JWT trên Swagger UI
                                new SecurityScheme()
                                        .name(securitySchemeName)
                                        .type(SecurityScheme.Type.HTTP) // Xác thực qua HTTP Header
                                        .scheme("bearer") // Chuẩn Bearer
                                        .bearerFormat("JWT") // Định dạng token là JWT
                                        .description("Nhập Bearer Token lấy từ Keycloak hoặc Self-IDP"))); // Hướng dẫn cho người dùng
    }
}
