package com.iam.controller; // Khai báo package chứa các REST Controller

import com.iam.dto.request.LoginRequest; // DTO đăng nhập
import com.iam.dto.request.LogoutRequest; // DTO đăng xuất
import com.iam.dto.request.RefreshTokenRequest; // DTO làm mới token
import com.iam.dto.request.RegisterRequest; // DTO đăng ký
import com.iam.dto.response.ApiResponse; // Chuẩn JSON trả về
import com.iam.dto.response.LoginResponse; // DTO kết quả đăng nhập/đăng ký
import com.iam.dto.response.TokenResponse; // DTO kết quả token
import com.iam.entity.PasswordResetToken; // Entity lưu OTP
import com.iam.entity.Role; // Entity vai trò
import com.iam.entity.User; // Entity người dùng
import com.iam.exception.AppException; // Ngoại lệ ứng dụng
import com.iam.exception.ErrorCode; // Mã lỗi chuẩn
import com.iam.repository.PasswordResetTokenRepository; // Repository bảng password_reset_tokens
import com.iam.repository.UserRepository; // Repository bảng users
import com.iam.security.JwtTokenProvider; // Bộ tạo & kiểm tra JWT nội bộ
import com.iam.service.AuthService; // Interface chiến lược xác thực (Keycloak / Self)
import com.iam.service.EmailService; // Service gửi email OTP
import com.iam.service.KeycloakAdminService; // Service giao tiếp Keycloak
import io.swagger.v3.oas.annotations.Operation; // Mô tả Swagger
import io.swagger.v3.oas.annotations.tags.Tag; // Nhóm Swagger
import jakarta.validation.Valid; // Kích hoạt validation DTO
import lombok.RequiredArgsConstructor; // Tự động inject biến final
import lombok.extern.slf4j.Slf4j; // Kích hoạt logger
import org.springframework.beans.factory.annotation.Value; // Đọc cấu hình từ application.yml
import org.springframework.security.crypto.password.PasswordEncoder; // Bộ mã hóa BCrypt
import org.springframework.transaction.annotation.Transactional; // Giao dịch DB
import org.springframework.web.bind.annotation.*; // Annotation REST

import java.time.LocalDateTime; // Ngày giờ
import java.util.HashMap; // Map
import java.util.List; // Danh sách
import java.util.Map; // Interface Map
import java.util.Set; // Tập hợp
import java.util.stream.Collectors; // Stream

@RestController // Đánh dấu REST Controller
@RequestMapping({"/api/auth", "/api/v1/auth"}) // Đường dẫn gốc cho nhóm API xác thực (được permitAll trong SecurityConfig)
@RequiredArgsConstructor // Inject toàn bộ dependency final
@Slf4j // Tạo biến log
@Tag(name = "Xác thực & Danh tính (Authentication)", description = "Các API Đăng nhập, Đăng ký, Refresh Token, Đăng xuất hỗ trợ Dual-IDP")
public class AuthController {

    private final AuthService authService; // Service xác thực (KeycloakAuthServiceImpl hoặc SelfAuthServiceImpl)
    private final KeycloakAdminService keycloakAdminService; // Service gọi Keycloak Admin API
    private final UserRepository userRepository; // Repository truy vấn bảng users
    private final PasswordResetTokenRepository passwordResetTokenRepository; // Repository lưu/tìm OTP
    private final EmailService emailService; // Service gửi Gmail OTP
    private final PasswordEncoder passwordEncoder; // Bộ mã hóa BCrypt
    private final JwtTokenProvider jwtTokenProvider; // Bộ sinh JWT nội bộ
    private final com.iam.service.TwoFactorSessionManager twoFactorSessionManager; // Bộ lưu tạm token Keycloak khi chờ xác thực 2FA

    @Value("${app.idp.provider:keycloak}") // Đọc chế độ IDP hiện tại ('keycloak' hoặc 'self')
    private String idpProvider;

    @Value("${app.keycloak.auth-server-url:http://localhost:8180}") // URL Keycloak Server
    private String keycloakServerUrl;

    @Value("${app.keycloak.realm:iam-realm}") // Tên Realm trên Keycloak
    private String keycloakRealm;

    @Value("${app.keycloak.client-id:iam-frontend}") // Client ID trên Keycloak
    private String keycloakClientId;

    @GetMapping("/keycloak-config") // API trả về cấu hình Keycloak cho Frontend biết đang bật hay tắt SSO
    @Operation(summary = "Lấy cấu hình Identity Server Keycloak cho Frontend")
    public ApiResponse<Map<String, Object>> getKeycloakConfig() {
        Map<String, Object> config = new HashMap<>(); // Tạo Map chứa thông tin cấu hình
        config.put("enabled", "keycloak".equalsIgnoreCase(idpProvider)); // true nếu app.idp.provider=keycloak
        config.put("serverUrl", keycloakServerUrl); // Gắn URL Keycloak
        config.put("realm", keycloakRealm); // Gắn tên Realm
        config.put("clientId", keycloakClientId); // Gắn Client ID
        config.put("loginUrl", keycloakAdminService.getLoginPageUrl()); // Gắn link trang đăng nhập Keycloak
        return ApiResponse.ok(config); // Trả về JSON cấu hình
    }

    @PostMapping("/login") // API Đăng nhập (chấp nhận body rỗng ở chế độ Keycloak để trả về loginUrl)
    @Operation(summary = "Đăng nhập hệ thống (Keycloak: trả về link login hoặc token direct; Self-IDP: xác thực DB & cấp JWT)")
    public ApiResponse<LoginResponse> login(@RequestBody(required = false) LoginRequest request) {
        return ApiResponse.ok("Xử lý đăng nhập thành công", authService.login(request)); // Gọi AuthService xử lý theo chế độ IDP
    }

    @PostMapping("/register") // API Đăng ký tài khoản mới
    @Operation(summary = "Đăng ký người dùng mới (Keycloak: tạo trên Keycloak & sync DB; Self-IDP: tạo trong DB)")
    public ApiResponse<LoginResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ApiResponse.ok("Đăng ký thành công", authService.register(request)); // Gọi AuthService đăng ký
    }

    @PostMapping("/refresh-token") // API Làm mới Access Token
    @Operation(summary = "Làm mới Access Token (Từ Keycloak hoặc Self-IDP)")
    public ApiResponse<TokenResponse> refreshToken(@Valid @RequestBody RefreshTokenRequest request) {
        return ApiResponse.ok("Làm mới token thành công", authService.refreshToken(request)); // Gọi AuthService cấp token mới
    }

    @PostMapping("/logout") // API Đăng xuất tài khoản
    @Operation(summary = "Đăng xuất tài khoản (Thu hồi token trên Keycloak hoặc Self-IDP)")
    public ApiResponse<Void> logout(@RequestBody(required = false) LogoutRequest request) {
        authService.logout(request); // Gọi AuthService thu hồi Refresh Token / hủy phiên Keycloak
        return ApiResponse.ok("Đăng xuất thành công", null); // Trả về thông báo thành công
    }

    @PostMapping("/forgot-password") // API Yêu cầu gửi mã OTP đặt lại mật khẩu về Gmail
    @Operation(summary = "Yêu cầu mã OTP đặt lại mật khẩu gửi về Email")
    @Transactional // Bọc trong transaction
    // @RequestBody là annotation của SpringBoot để đọc dữ liệu JSON từ body của HTTPrequest mà client gửi lên sau đó chuyển thành đối tượng java 
    //  Map<String, String> body là kiểu dữ liệu Map chứa cặp key-value (key là tên trường, value là giá trị)
    public ApiResponse<String> forgotPassword(@RequestBody Map<String, String> body) {
        String email = body != null ? body.get("email") : null; // Lấy giá trị của key "Email" từ dữ liệu Json gửi lên 
        // , nếu body null thì email = null
        if (email == null || email.isBlank()) { // Nếu email trống
            throw new AppException(ErrorCode.INVALID_REQUEST, "Email không được để trống!"); // Báo lỗi 400
        }
        // tìm user trong bảng user trong database -- cột email , nếu ko tìm thấy thì tìm --cột username , cả 2 ko có báo lỗi 404
        User user = userRepository.findByEmail(email.trim()) // Tìm user theo email
                .or(() -> userRepository.findByUsername(email.trim())) // Không thấy thì tìm theo username
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND, "Không tìm thấy tài khoản với email " + email)); // Không có -> 404

        String otp = String.format("%06d", new java.util.Random().nextInt(1000000)); // Sinh ngẫu nhiên mã OTP gồm 6 chữ số
        String tokenStr = "FORGOT:" + user.getId() + ":" + otp; // Ghép tiền tố "FORGOT:" để phân biệt với OTP 2FA

        PasswordResetToken token = PasswordResetToken.builder() // Tạo bản ghi OTP lưu DB
                .userId(user.getId()) // Gắn ID user
                .token(tokenStr) // Gắn chuỗi định danh OTP
                .expiresAt(LocalDateTime.now().plusMinutes(5)) // Hết hạn sau 5 phút
                .used(false) // Chưa sử dụng
                .build();   
        passwordResetTokenRepository.save(token); // Lưu OTP xuống bảng password_reset_tokens

        emailService.sendOtpEmail( // Gửi email HTML chứa OTP về Gmail của user
                user.getEmail(),
                otp,
                "Mã OTP Đặt Lại Mật Khẩu - IAM Verse",
                "Khôi Phục Mật Khẩu",
                "Bạn đã gửi yêu cầu đặt lại mật khẩu cho tài khoản <strong>" + user.getEmail() + "</strong>."
        );

        return ApiResponse.ok("Mã OTP đã được gửi đến email " + user.getEmail() + " ✨", otp); // Trả về thông báo thành công
    }

    @PostMapping("/reset-password") // API Xác nhận OTP và đặt lại mật khẩu mới
    @Operation(summary = "Đặt lại mật khẩu bằng mã OTP đã nhận qua Email")
    @Transactional // Bọc trong transaction
    public ApiResponse<String> resetPasswordWithOtp(@RequestBody Map<String, String> body) {
        String email = body != null ? body.get("email") : null; // Lấy email
        String otpCode = body != null ? body.get("otpCode") : null; // Lấy mã OTP người dùng nhập
        String newPassword = body != null ? body.get("newPassword") : null; // Lấy mật khẩu mới

        if (email == null || email.isBlank() || otpCode == null || otpCode.isBlank() || newPassword == null || newPassword.isBlank()) {
            throw new AppException(ErrorCode.INVALID_REQUEST, "Vui lòng nhập đầy đủ email, mã OTP và mật khẩu mới!"); // Thiếu trường -> báo 400
        }

        User user = userRepository.findByEmail(email.trim()) // Tìm user trong DB
                .or(() -> userRepository.findByUsername(email.trim()))
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND, "Không tìm thấy tài khoản với email này!"));

        String expectedToken = "FORGOT:" + user.getId() + ":" + otpCode.trim(); // Tạo chuỗi khóa cần đối chiếu
        PasswordResetToken token = passwordResetTokenRepository.findByTokenAndUsedFalse(expectedToken) // Tìm OTP chưa dùng trong DB
                .orElseThrow(() -> new AppException(ErrorCode.INVALID_REQUEST, "Mã OTP không đúng hoặc đã được sử dụng!"));

        if (token.getExpiresAt().isBefore(LocalDateTime.now())) { // Kiểm tra OTP đã quá hạn 5 phút chưa
            throw new AppException(ErrorCode.INVALID_REQUEST, "Mã OTP đã hết hạn, vui lòng yêu cầu mã mới!");
        }

        token.setUsed(true); // Đánh dấu OTP đã sử dụng để chống dùng lại
        passwordResetTokenRepository.save(token); // Lưu trạng thái OTP

        user.setPasswordHash(passwordEncoder.encode(newPassword)); // Băm mật khẩu mới bằng BCrypt và gán cho user
        userRepository.save(user); // Lưu mật khẩu mới xuống SQL Server

        String kId = user.getKeycloakId(); // Lấy keycloakId của user
        if (kId == null || kId.isBlank()) { // Nếu chưa có keycloakId trong DB thì thử tìm trên Keycloak
            kId = keycloakAdminService.findUserIdByUsernameOrEmail(user.getUsername(), user.getEmail());
            if (kId != null) { // Nếu tìm thấy trên Keycloak
                user.setKeycloakId(kId); // Cập nhật lại keycloakId vào DB
                userRepository.save(user);
            }
        }
        if (kId != null && !kId.isBlank()) { // Nếu có tài khoản trên Keycloak
            try {
                keycloakAdminService.resetPassword(kId, newPassword); // Đồng bộ mật khẩu mới sang Keycloak
            } catch (Exception ex) {
                log.warn("Failed to sync reset password to Keycloak: {}", ex.getMessage()); // Ghi log cảnh báo nếu lỗi kết nối Keycloak
            }
        }

        return ApiResponse.ok("Đặt lại mật khẩu thành công! Hãy đăng nhập với mật khẩu mới ✨", "SUCCESS"); // Trả kết quả thành công
    }

    @PostMapping("/verify-2fa") // API Xác thực OTP 2FA sau khi đăng nhập thành công bước 1
    @Operation(summary = "Xác thực OTP 2FA sau khi đăng nhập")
    @Transactional // Bọc trong transaction
    public ApiResponse<LoginResponse> verify2fa(@RequestBody Map<String, String> body) {
        String email = body != null ? body.get("email") : null; // Lấy email/username
        String otpCode = body != null ? body.get("otpCode") : null; // Lấy mã OTP 6 số

        if (email == null || otpCode == null) {
            throw new AppException(ErrorCode.INVALID_REQUEST, "Email và mã OTP không được để trống"); // Báo lỗi 400
        }

        User user = userRepository.findByEmail(email.trim()) // Tìm user trong DB
                .or(() -> userRepository.findByUsername(email.trim()))
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND, "Không tìm thấy người dùng"));

// việc gắn user.id này đảm bảo mã otp của mỗi user là duy nhất, 
// //tránh trường hợp 2 user khác nhau cùng nhập 1 mã otp giống nhau sẽ bị nhầm lẫn.
        String expectedToken = "2FA_LOGIN:" + user.getId() + ":" + otpCode.trim(); // Chuỗi định danh OTP đăng nhập 2FA
        PasswordResetToken token = passwordResetTokenRepository.findByTokenAndUsedFalse(expectedToken) // Tìm OTP chưa sử dụng
                .orElseThrow(() -> new AppException(ErrorCode.INVALID_REQUEST, "Mã OTP không chính xác hoặc đã hết hạn!"));

        if (token.getExpiresAt().isBefore(LocalDateTime.now())) { // Kiểm tra hạn 5 phút
            throw new AppException(ErrorCode.INVALID_REQUEST, "Mã OTP đã hết hạn, vui lòng đăng nhập lại!");
        }

        token.setUsed(true); // Đánh dấu OTP đã sử dụng
        passwordResetTokenRepository.save(token); // Lưu lại DB

        // Lấy lại Token Keycloak đã lưu tạm ở bước Login (nếu đang chạy chế độ Keycloak)
        com.iam.dto.response.TokenResponse kcTokens = twoFactorSessionManager.retrieveAndRemove(expectedToken);

        String accessToken; // Biến chứa Access Token chính thức
        String refreshToken; // Biến chứa Refresh Token chính thức
        String tokenType = "Bearer"; // Loại token
        Long expiresIn = 3600L; // Thời hạn mặc định 1 giờ

        if (kcTokens != null && kcTokens.getAccessToken() != null) { // Nếu có token từ Keycloak
            accessToken = kcTokens.getAccessToken(); // Lấy Access Token Keycloak
            refreshToken = kcTokens.getRefreshToken(); // Lấy Refresh Token Keycloak
            if (kcTokens.getExpiresIn() != null) expiresIn = kcTokens.getExpiresIn(); // Lấy thời hạn từ Keycloak
            if (kcTokens.getTokenType() != null) tokenType = kcTokens.getTokenType(); // Lấy tokenType
        } else { // Nếu là chế độ Self-IDP
            String authorities = user.getRoles() != null // Nối danh sách role thành chuỗi quyền
                    ? user.getRoles().stream().map(Role::getCode).collect(Collectors.joining(","))
                    : "ROLE_USER";
            accessToken = jwtTokenProvider.generateAccessToken(user.getUsername(), authorities); // Tự ký Access Token JWT nội bộ
            refreshToken = jwtTokenProvider.generateRefreshToken(user.getUsername()); // Tự ký Refresh Token nội bộ
        }

        Map<String, Object> userProfile = new HashMap<>(); // Đóng gói hồ sơ user trả về cho Frontend
        userProfile.put("id", user.getId()); // ID user
        userProfile.put("username", user.getUsername()); // Tên đăng nhập
        userProfile.put("email", user.getEmail()); // Email
        userProfile.put("fullName", user.getFullName() != null ? user.getFullName() : user.getUsername()); // Họ tên
        userProfile.put("avatarUrl", user.getAvatarUrl()); // Ảnh đại diện
        userProfile.put("isActive", user.isEnabled() && !user.isDeleted()); // Trạng thái hoạt động
        userProfile.put("isLocked", user.isLocked()); // Trạng thái khóa
        userProfile.put("twoFactorEnabled", user.isTwoFactorEnabled()); // Trạng thái 2FA
        userProfile.put("twoFactorMethod", "EMAIL"); // Phương thức 2FA
        userProfile.put("roles", user.getRoles() != null ? user.getRoles().stream().map(Role::getCode).collect(Collectors.toList()) : List.of("USER")); // Danh sách mã vai trò

        Set<String> perms = user.getRoles() != null // Gom toàn bộ mã quyền từ các vai trò của user
                ? user.getRoles().stream()
                    .filter(r -> r.getPermissions() != null)
                    .flatMap(r -> r.getPermissions().stream().map(com.iam.entity.Permission::getCode))
                    .collect(Collectors.toSet())
                : Set.of();
        userProfile.put("permissions", perms); // Gắn danh sách quyền

        LoginResponse resp = LoginResponse.builder() // Tạo LoginResponse hoàn chỉnh
                .message("Xác thực 2FA thành công!")
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType(tokenType)
                .expiresIn(expiresIn)
                .username(user.getUsername())
                .user(userProfile)
                .build();

        return ApiResponse.ok("Xác thực 2FA thành công!", resp); // Trả về cho Frontend lưu session và vào Dashboard
    }
}
