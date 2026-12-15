package com.iam.service.impl; // Package chứa các lớp triển khai của AuthService

import com.iam.dto.request.LoginRequest; // DTO đăng nhập
import com.iam.dto.request.LogoutRequest; // DTO đăng xuất
import com.iam.dto.request.RefreshTokenRequest; // DTO làm mới token
import com.iam.dto.request.RegisterRequest; // DTO đăng ký
import com.iam.dto.response.LoginResponse; // DTO kết quả đăng nhập
import com.iam.dto.response.TokenResponse; // DTO kết quả token
import com.iam.entity.Permission; // Entity quyền
import com.iam.entity.Role; // Entity vai trò
import com.iam.entity.User; // Entity người dùng
import com.iam.exception.AppException; // Ngoại lệ ứng dụng
import com.iam.exception.ErrorCode; // Mã lỗi chuẩn
import com.iam.repository.RoleRepository; // Repository vai trò
import com.iam.repository.UserRepository; // Repository người dùng
import com.iam.service.AuthService; // Interface AuthService
import com.iam.service.KeycloakAdminService; // Service giao tiếp Keycloak
import lombok.RequiredArgsConstructor; // Inject biến final
import lombok.extern.slf4j.Slf4j; // Logger
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty; // Khởi tạo Bean theo cấu hình
import org.springframework.context.annotation.Primary; // Đánh dấu Bean ưu tiên mặc định
import org.springframework.stereotype.Service; // Đánh dấu Service
import org.springframework.transaction.annotation.Transactional; // Giao dịch DB

import java.util.*; // Tiện ích Java
import java.util.stream.Collectors; // Stream

@Service // Đăng ký Bean Service
@Primary // Bean mặc định được ưu tiên inject cho AuthService
//nên khi bật Keycloak, toàn bộ lời gọi authService trong AuthController tự động chạy vào KeycloakAuthServiceImpl.
@ConditionalOnProperty(name = "app.idp.provider", havingValue = "keycloak", matchIfMissing = true) // Kích hoạt khi app.idp.provider=keycloak
@RequiredArgsConstructor // Inject toàn bộ biến final
@Slf4j // Tạo biến log
public class KeycloakAuthServiceImpl implements AuthService {

    private final KeycloakAdminService keycloakAdminService; // Gọi API sang Keycloak Server
    private final UserRepository userRepository; // Thao tác bảng users
    private final RoleRepository roleRepository; // Thao tác bảng roles
    private final com.iam.repository.PasswordResetTokenRepository passwordResetTokenRepository; // Repository lưu OTP 2FA
    private final com.iam.service.EmailService emailService; // Service gửi email OTP
    private final com.iam.service.TwoFactorSessionManager twoFactorSessionManager; // Lưu tạm token Keycloak khi chờ nhập OTP 2FA

    @Override // Xử lý đăng nhập ở chế độ Keycloak
    public LoginResponse login(LoginRequest request) {
        log.info("Processing login in KEYCLOAK mode"); // Ghi log

        String target = request != null ? request.getUsernameOrEmail() : null; // Lấy username hoặc email nếu có

        if (target != null && !target.isBlank() && request.getPassword() != null && !request.getPassword().isBlank()) { // Nếu client truyền username & password
            TokenResponse tokenResponse = keycloakAdminService.loginDirect(target, request.getPassword()); // Gọi Keycloak lấy access_token & refresh_token trực tiếp

            Optional<User> userOpt = userRepository.findByUsername(target) // Tìm user tương ứng trong DB nội bộ của IAM
                    .or(() -> userRepository.findByEmail(target));

            if (userOpt.isPresent() && userOpt.get().isTwoFactorEnabled()) { // Nếu user tồn tại trong DB và đang bật bảo vệ 2FA
                User u = userOpt.get(); // Lấy Entity User
                String otp = String.format("%06d", new java.util.Random().nextInt(1000000)); // Sinh OTP 6 chữ số ngẫu nhiên
                String tokenStr = "2FA_LOGIN:" + u.getId() + ":" + otp; // Chuỗi định danh OTP 2FA
                com.iam.entity.PasswordResetToken token = com.iam.entity.PasswordResetToken.builder() // Tạo bản ghi OTP
                        .userId(u.getId()) // ID user
                        .token(tokenStr) // Chuỗi OTP
                        .expiresAt(java.time.LocalDateTime.now().plusMinutes(5)) // Hết hạn sau 5 phút
                        .used(false) // Chưa dùng
                        .build();
                passwordResetTokenRepository.save(token); // Lưu OTP xuống DB
                twoFactorSessionManager.storeSession(tokenStr, tokenResponse, 5); // Cất tạm token Keycloak vào RAM chờ xác thực OTP

                emailService.sendOtpEmail( // Gửi email OTP về Gmail của user
                        u.getEmail(),
                        otp,
                        "Mã OTP Đăng Nhập (2FA) - IAM Verse",
                        "Xác Thực Đăng Nhập 2FA",
                        "Tài khoản của bạn đã kích hoạt bảo vệ 2FA. Vui lòng nhập mã OTP để hoàn tất đăng nhập."
                );

                return LoginResponse.builder() // Trả về yêu cầu nhập OTP (chưa trả token)
                // Bật cờ báo cho Frontend biết người dùng cần phải nhập thêm mã OTP (chứ chưa vào thẳng trang chủ được).
                        .requires2fa(true)
                        .message("Tài khoản đã kích hoạt 2FA. Mã OTP đã được gửi đến email " + u.getEmail())
                        .build();
            }

            // nếu ko bật xác minh 2 bước 2FA thì tiếp xuống đây 
            //Tạo một Map rỗng để chứa hồ sơ người dùng (user) trả về cho Frontend.
            Map<String, Object> userProfile = new HashMap<>(); 
            if (userOpt.isPresent()) { // Nếu tìm thấy user trong DB IAM
                User u = userOpt.get(); //Mở hộp Optional để lấy đối tượng User thật ra.
                userProfile.put("id", u.getId()); // ID user
                userProfile.put("username", u.getUsername()); // Tên đăng nhập
                userProfile.put("email", u.getEmail()); // Email
                userProfile.put("fullName", u.getFullName() != null ? u.getFullName() : u.getUsername()); // Họ tên
                userProfile.put("isActive", u.isEnabled() && !u.isDeleted()); // Trạng thái kích hoạt
                userProfile.put("isLocked", u.isLocked()); // Trạng thái khóa



                List<String> roles = u.getRoles() != null // Lấy danh sách mã vai trò từ DB
                        ? u.getRoles().stream().map(Role::getCode).collect(Collectors.toList())
                        : List.of("USER");
                userProfile.put("roles", roles); // Gắn danh sách vai trò

                Set<String> perms = u.getRoles() != null // Gom toàn bộ mã quyền từ các vai trò
                        ? u.getRoles().stream()
                            .filter(r -> r.getPermissions() != null)
                            .flatMap(r -> r.getPermissions().stream().map(Permission::getCode)) 
                            .collect(Collectors.toSet()) //Đổ toàn bộ mã quyền vào một Set (tập hợp không chứa phần tử trùng lặp).
                        : Set.of(); //•  Nếu user không có vai trò nào, trả về một tập hợp rỗng.
                userProfile.put("permissions", perms); // Gắn danh sách quyền
                //• Đưa tập hợp mã quyền này vào userProfile để Frontend dựa vào đó ẩn/hiện các nút bấm trên giao diện.


            } else { //Người dùng đã nhập đúng tài khoản/mật khẩu bên Keycloak (nên mới chạy được tới đây),
                userProfile.put("id", 1);
                userProfile.put("username", target);
                userProfile.put("email", target);
                userProfile.put("fullName", target);
                userProfile.put("isActive", true);
                userProfile.put("isLocked", false);
                userProfile.put("roles", List.of("USER"));
                userProfile.put("permissions", List.of());
            }

            //Trả về bộ token của Keycloak (accessToken, refreshToken, expiresIn) đính kèm cục dữ liệu userProfile vừa dựng ở trên.
            return LoginResponse.builder() 
                    .message("Đăng nhập Keycloak thành công!")
                    .provider("KEYCLOAK")
                    .accessToken(tokenResponse.getAccessToken())
                    .refreshToken(tokenResponse.getRefreshToken())
                    .tokenType(tokenResponse.getTokenType())
                    .expiresIn(tokenResponse.getExpiresIn())
                    .username(target)
                    .user(userProfile)
                    .build();
        }

        // Nếu không truyền username/password -> Trả về thông báo & link đăng nhập SSO của Keycloak (chuẩn Đề 2 mục 1)
        return LoginResponse.builder()
                .message("Hệ thống đang sử dụng Keycloak làm Identity Server. Vui lòng mở trình duyệt và truy cập trang đăng nhập của Keycloak để lấy Access Token.")
                .provider("KEYCLOAK")
                .loginUrl(keycloakAdminService.getLoginPageUrl())
                .build();
    }

    @Override // Đăng ký tài khoản trên Keycloak và đồng bộ vào Database nội bộ
    @Transactional // Bọc trong transaction
    public LoginResponse register(RegisterRequest request) {
        String effectiveUsername = request.getEffectiveUsername(); // Lấy username (hoặc email)
        log.info("Processing register in KEYCLOAK mode for username={}, email={}", effectiveUsername, request.getEmail()); // Ghi log

        if (userRepository.existsByUsername(effectiveUsername) || userRepository.existsByEmail(request.getEmail())) { // Kiểm tra trùng trong DB
            throw new AppException(ErrorCode.USER_EXISTED); // Trùng -> 409 Conflict
        }

        String keycloakId = keycloakAdminService.createUser( // Tạo tài khoản trên Keycloak trước để lấy UUID
                effectiveUsername,
                request.getEmail().trim(),
                request.getPassword(),
                request.getFullName()
        );

        Set<Role> roles = new HashSet<>(); // khởi tạo tập vai trò
        Optional<Role> defaultRole = roleRepository.findByCode("USER"); // Tìm vai trò mặc định "USER"
        defaultRole.ifPresent(roles::add); // Gán vai trò USER

        User user = User.builder() // Tạo Entity User đồng bộ vào DB nội bộ
                .username(effectiveUsername) // Gán username
                .email(request.getEmail().trim()) // Gán email
                .fullName(request.getFullName()) // Gán họ tên
                .phoneNumber(request.getPhoneNumber()) // Gán số điện thoại
                .keycloakId(keycloakId) // Lưu UUID của Keycloak
                .authProvider("KEYCLOAK") // Đánh dấu nguồn xác thực là KEYCLOAK
                .locked(false) // Không khóa
                .enabled(true) // Kích hoạt
                .roles(roles) // Gán vai trò USER
                .build();

        userRepository.save(user); // Lưu xuống SQL Server
        log.info("Synchronized user to IAM database with keycloakId={}", keycloakId); // Ghi log

        return LoginResponse.builder() // Trả về kết quả đăng ký thành công kèm link đăng nhập Keycloak
                .message("Đăng ký tài khoản thành công trên Keycloak và đã đồng bộ vào Database nội bộ của IAM.")
                .provider("KEYCLOAK")
                .username(user.getUsername())
                .loginUrl(keycloakAdminService.getLoginPageUrl())
                .build();
    }

    @Override // Làm mới token thông qua Keycloak
    public TokenResponse refreshToken(RefreshTokenRequest request) {
        log.info("Refreshing token via Keycloak"); // Ghi log
        return keycloakAdminService.refreshKeycloakToken(request.getRefreshToken()); // Gọi KeycloakAdminService xin token mới
    }

    @Override // Đăng xuất thông qua Keycloak
    public void logout(LogoutRequest request) {
        log.info("Logging out from Keycloak"); // Ghi log
        if (request != null && request.getRefreshToken() != null && !request.getRefreshToken().isBlank()) { // Nếu có refreshToken
            keycloakAdminService.logoutToken(request.getRefreshToken()); // Gọi KeycloakAdminService hủy session SSO trên Keycloak
        }
    }
}
