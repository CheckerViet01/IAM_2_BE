package com.iam.config; // Package chứa các lớp cấu hình hệ thống

import com.iam.filter.JwtAuthenticationFilter; // Filter tự viết để xác thực JWT ở chế độ Self-IDP
import com.iam.filter.UserExistenceFilter; // Filter kiểm tra user có tồn tại, không khóa, không xóa mềm trong DB IAM
import lombok.RequiredArgsConstructor; // Lombok tự động tạo constructor cho các biến final
import org.springframework.beans.factory.annotation.Value; // Đọc giá trị cấu hình từ application.yml
import org.springframework.context.annotation.Bean; // Đánh dấu phương thức trả về một Spring Bean
import org.springframework.context.annotation.Configuration; // Đánh dấu lớp cấu hình của Spring
import org.springframework.security.authentication.AuthenticationManager; // Bộ quản lý xác thực của Spring Security
import org.springframework.security.config.Customizer; // Hỗ trợ cấu hình mặc định theo chuẩn lambda
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration; // Lấy AuthenticationManager từ cấu hình Spring
import org.springframework.security.config.annotation.web.builders.HttpSecurity; // Đối tượng cấu hình bảo mật HTTP
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity; // Kích hoạt tính năng bảo mật Web của Spring Security
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer; // Hỗ trợ tắt các cấu hình mặc định (như CSRF)
import org.springframework.security.config.http.SessionCreationPolicy; // Cấu hình chính sách quản lý Session
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder; // Thuật toán băm mật khẩu BCrypt
import org.springframework.security.crypto.password.PasswordEncoder; // Interface chuẩn mã hóa mật khẩu
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter; // Filter mặc định của OAuth2 Resource Server (Keycloak)
import org.springframework.security.web.SecurityFilterChain; // Chuỗi bộ lọc bảo mật HTTP
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter; // Filter đăng nhập mặc định của Spring
import org.springframework.web.cors.CorsConfiguration; // Cấu hình chính sách chia sẻ tài nguyên khác nguồn (CORS)
import org.springframework.web.cors.CorsConfigurationSource; // Nguồn cung cấp cấu hình CORS
import org.springframework.web.cors.UrlBasedCorsConfigurationSource; // Áp dụng CORS theo từng đường dẫn URL

import java.util.List; // Lớp danh sách của Java

@Configuration // Khai báo đây là lớp cấu hình Spring
@EnableWebSecurity // Bật Spring Security cho ứng dụng web
@RequiredArgsConstructor // Tự động inject các dependency khai báo final
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter; // Inject filter xác thực JWT nội bộ
    private final UserExistenceFilter userExistenceFilter; // Inject filter kiểm tra user trong DB IAM

    @Value("${app.idp.provider:keycloak}") // Đọc chế độ IDP từ application.yml (mặc định là keycloak)
    private String idpProvider;

    @Bean // Đăng ký Bean mã hóa mật khẩu dùng chung toàn hệ thống
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(); // Sử dụng thuật toán băm BCrypt an toàn (tự động sinh Salt)
    }

    @Bean // Đăng ký Bean AuthenticationManager để dùng trong SelfAuthServiceImpl khi login
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager(); // Trả về AuthenticationManager mặc định của Spring
    }

    @Bean // Định nghĩa chuỗi lọc bảo mật chính cho mọi HTTP Request
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable) // Tắt CSRF vì hệ thống dùng REST API Stateless với JWT
                .cors(cors -> cors.configurationSource(corsConfigurationSource())) // Kích hoạt cấu hình CORS cho phép Frontend gọi API
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)) // Không lưu Session trên server (mỗi request độc lập qua Token)
                .authorizeHttpRequests(auth -> auth // Phân quyền truy cập theo đường dẫn URL
                        .requestMatchers( // Danh sách các đường dẫn công khai không cần đăng nhập
                                "/api/auth/**",
                                "/api/v1/auth/**",
                                "/v3/api-docs/**",
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/uploads/**",
                                "/.well-known/**",
                                "/actuator/**",
                                "/internal/keycloak-events"
                        ).permitAll() // Cho phép tất cả mọi người truy cập các đường dẫn trên
                        .anyRequest().authenticated() // Mọi đường dẫn khác đều bắt buộc phải xác thực Token
                );

        if ("keycloak".equalsIgnoreCase(idpProvider)) { // Nếu cấu hình đang bật chế độ Keycloak
            // kích hoạt cơ chế OAuth2 Resource Server trong Spring Security ,  tự động xác thực các request gửi lên bằng JWT
            http.oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()));
            // Gắn UserExistenceFilter chạy ngay sau BearerTokenAuthenticationFilter để kiểm tra user có trong DB IAM không
            http.addFilterAfter(userExistenceFilter, BearerTokenAuthenticationFilter.class);
            //tự động đọc token từ http header có dạng :  Authorization: Bearer ...,
            // bọc chuỗi token thô vừa lấy được vào một đối tượng gọi là BearerTokenAuthenticationToken và chuyển giao cho AuthenticationManager xử lý.
            // Spring tự động tải Public Key từ đường dẫn issuer-uri của Keycloak ,
            // kiểm tra chữ ký , token hết hạn chưa , ng phát hành iss có khớp issuer-uri k 
            // nếu đúng tạo đối tượng jwtAuthenticationToken và lưu kết quả vào SecurityContextHolder 

        } else { // Nếu cấu hình đang bật chế độ Self-IDP
            // Gắn JwtAuthenticationFilter chạy trước UsernamePasswordAuthenticationFilter để giải mã JWT nội bộ
            http.addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);
            // Gắn UserExistenceFilter chạy ngay sau JwtAuthenticationFilter để kiểm tra trạng thái user trong DB
            http.addFilterAfter(userExistenceFilter, JwtAuthenticationFilter.class);
        }

        return http.build(); // Xây dựng và trả về SecurityFilterChain hoàn chỉnh
    }

    @Bean // Cấu hình CORS cho phép Frontend (localhost:4200) gọi sang Backend (localhost:8080)
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration(); // Tạo đối tượng cấu hình CORS
        configuration.setAllowedOrigins(List.of("*")); // Cho phép mọi domain/origin gọi vào API
        configuration.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")); // Cho phép các HTTP Method phổ biến
        configuration.setAllowedHeaders(List.of("*")); // Cho phép mọi loại Header (bao gồm Authorization)
        configuration.setExposedHeaders(List.of("Authorization")); // Cho phép client đọc header Authorization trả về

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource(); // Tạo nguồn map URL với cấu hình CORS
        source.registerCorsConfiguration("/**", configuration); // Áp dụng cấu hình CORS cho toàn bộ endpoint (/**)
        return source; // Trả về nguồn cấu hình CORS
    }
}
