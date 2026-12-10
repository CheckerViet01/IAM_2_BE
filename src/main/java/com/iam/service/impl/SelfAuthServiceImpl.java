package com.iam.service.impl; // Package chứa các lớp triển khai của AuthService

import com.iam.dto.request.LoginRequest; // DTO đăng nhập
import com.iam.dto.request.LogoutRequest; // DTO đăng xuất
import com.iam.dto.request.RefreshTokenRequest; // DTO làm mới token
import com.iam.dto.request.RegisterRequest; // DTO đăng ký
import com.iam.dto.response.LoginResponse; // DTO kết quả đăng nhập
import com.iam.dto.response.TokenResponse; // DTO kết quả token
import com.iam.entity.Permission; // Entity quyền
import com.iam.entity.RefreshToken; // Entity lưu Refresh Token trong DB
import com.iam.entity.Role; // Entity vai trò
import com.iam.entity.User; // Entity người dùng
import com.iam.exception.AppException; // Ngoại lệ ứng dụng
import com.iam.exception.ErrorCode; // Mã lỗi chuẩn
import com.iam.repository.RefreshTokenRepository; // Repository bảng refresh_tokens
import com.iam.repository.RoleRepository; // Repository bảng roles
import com.iam.repository.UserRepository; // Repository bảng users
import com.iam.security.CustomUserDetails; // UserDetails tùy chỉnh
import com.iam.security.JwtTokenProvider; // Bộ sinh & kiểm tra JWT nội bộ
import com.iam.service.AuthService; // Interface AuthService
import lombok.RequiredArgsConstructor; // Inject biến final
import lombok.extern.slf4j.Slf4j; // Logger
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty; // Khởi tạo Bean theo cấu hình
import org.springframework.security.authentication.AuthenticationManager; // Bộ xác thực Spring Security
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken; // Token chứa thông tin đăng nhập
import org.springframework.security.core.Authentication; // Kết quả xác thực
import org.springframework.security.core.context.SecurityContextHolder; // Ngữ cảnh bảo mật hiện tại
import org.springframework.security.crypto.password.PasswordEncoder; // Bộ mã hóa BCrypt
import org.springframework.stereotype.Service; // Đánh dấu Service
import org.springframework.transaction.annotation.Transactional; // Giao dịch DB

import java.time.LocalDateTime; // Ngày giờ
import java.util.*; // Tiện ích Java
import java.util.stream.Collectors; // Stream

@Service // Đăng ký Bean Service
@ConditionalOnProperty(name = "app.idp.provider", havingValue = "self") // Chỉ kích hoạt khi app.idp.provider=self
@RequiredArgsConstructor // Inject toàn bộ biến final
@Slf4j // Tạo biến log
public class SelfAuthServiceImpl implements AuthService {

    private final UserRepository userRepository; // Thao tác bảng users
    private final RoleRepository roleRepository; // Thao tác bảng roles
    private final RefreshTokenRepository refreshTokenRepository; // Thao tác bảng refresh_tokens
    private final PasswordEncoder passwordEncoder; // Bộ mã hóa BCrypt
    private final JwtTokenProvider jwtTokenProvider; // Bộ tạo và kiểm tra JWT
    private final AuthenticationManager authenticationManager; // Bộ xác thực của Spring Security
    private final com.iam.repository.PasswordResetTokenRepository passwordResetTokenRepository; // Repository lưu OTP
    private final com.iam.service.EmailService emailService; // Service gửi email OTP

    @Override // Xử lý đăng nhập bằng tài khoản lưu trong DB nội bộ
    @Transactional // Bọc trong transaction
    public LoginResponse login(LoginRequest request) {
        String target = request != null ? request.getUsernameOrEmail() : null; // Lấy username hoặc email
        log.info("Processing login in SELF-IDP mode for user={}", target); // Ghi log

        if (target == null || request.getPassword() == null) { // Nếu thiếu thông tin đăng nhập
            throw new AppException(ErrorCode.INVALID_CREDENTIALS, "Vui lòng nhập đầy đủ tên đăng nhập/email và mật khẩu"); // Ném lỗi 401
        }

        Authentication authentication = authenticationManager.authenticate( // Gọi Spring Security xác thực (CustomUserDetailsService + BCrypt)
                new UsernamePasswordAuthenticationToken(target, request.getPassword())
        ); // usernamepasswordAuthenticationToken là một đối tượng Authentication chuẩn của Spring Security, chứa thông tin đăng nhập username và password. 
        // //Nó được gửi đến AuthenticationManager để xác thực. và lưu thông tin user , authority , authecicate = true vào SecurityContextHolder nếu xác thực thành công.

        SecurityContextHolder.getContext().setAuthentication(authentication); // Lưu thông tin đã xác thực vào SecurityContext

        //Lấy đối tượng định danh (principal) từ authentication
        //vừa xác thực thành công ở bước trước và ép kiểu về class CustomUserDetails của dự án.
        CustomUserDetails userDetails = (CustomUserDetails) authentication.getPrincipal(); // Lấy CustomUserDetails
        User user = userDetails.getUser(); // Lấy Entity User gốc

        user.setLastLoginAt(LocalDateTime.now()); // Cập nhật thời điểm đăng nhập cuối
        userRepository.save(user); // Lưu xuống DB

        if (user.isTwoFactorEnabled()) { // Nếu user đã bật bảo vệ 2 bước (2FA) 
        //hệ thống sẽ chưa cấp JWT Token ngay mà gửi mã OTP qua email để xác minh bước 2.
            String otp = String.format("%06d", new java.util.Random().nextInt(1000000)); // Sinh OTP 6 chữ số ngẫu nhiên
            String tokenStr = "2FA_LOGIN:" + user.getId() + ":" + otp; // Tạo chuỗi định danh OTP cho 2FA Login
            com.iam.entity.PasswordResetToken token = com.iam.entity.PasswordResetToken.builder() // Tạo bản ghi OTP
                    .userId(user.getId()) // gắn id của người dùng đang đăng nhập 
                    .token(tokenStr) // Chuỗi OTP
                    .expiresAt(LocalDateTime.now().plusMinutes(5)) // Hết hạn sau 5 phút
                    .used(false) // Chưa sử dụng
                    .build();
            passwordResetTokenRepository.save(token); // Lưu OTP xuống DB

            emailService.sendOtpEmail( // Gửi email OTP về Gmail của user
                    user.getEmail(),
                    otp,
                    "Mã OTP Đăng Nhập (2FA) - IAM Verse",
                    "Xác Thực Đăng Nhập 2FA",
                    "Tài khoản của bạn đã kích hoạt bảo vệ 2FA. Vui lòng nhập mã OTP để hoàn tất đăng nhập."
            );

            return LoginResponse.builder() // Trả về yêu cầu nhập OTP (chưa cấp JWT)
                    .requires2fa(true) //trả về cho Frontend cờ requires2fa = true (không kèm token)
                    //để Frontend chuyển màn hình sang ô nhập mã OTP.
                    .message("Tài khoản đã kích hoạt 2FA. Mã OTP đã được gửi đến email " + user.getEmail())
                    .build();
        }

        // Nếu tài khoản không bật 2FA, luồng chạy đi tiếp xuống đây để tạo vé truy cập.
        String accessToken = jwtTokenProvider.generateAccessToken(authentication); // Sinh Access Token JWT (hạn 1 giờ)
        String refreshTokenStr = jwtTokenProvider.generateRefreshToken(user.getUsername()); // Sinh Refresh Token JWT (hạn 7 ngày)

        RefreshToken refreshToken = RefreshToken.builder() // Lưu Refresh Token vào DB để quản lý thu hồi khi Logout
                .userId(user.getId()) // ID user
                .token(refreshTokenStr) // Chuỗi Refresh Token
                .expiresAt(LocalDateTime.now().plusDays(7)) // Hết hạn sau 7 ngày
                .revoked(false) // Chưa bị thu hồi
                .build();
        refreshTokenRepository.save(refreshToken); // Lưu xuống bảng refresh_tokens

        Map<String, Object> userProfile = new HashMap<>(); // Đóng gói thông tin user trả về cho Frontend
        userProfile.put("id", user.getId()); // ID user
        userProfile.put("username", user.getUsername()); // Tên đăng nhập
        userProfile.put("email", user.getEmail()); // Email
        userProfile.put("fullName", user.getFullName() != null ? user.getFullName() : user.getUsername()); // Họ tên
        userProfile.put("isActive", user.isEnabled() && !user.isDeleted()); // Trạng thái kích hoạt
        userProfile.put("isLocked", user.isLocked()); // Trạng thái khóa

        //Kiểm tra nếu user có danh sách vai trò thì dùng Java Stream trích xuất ra danh sách mã vai trò (ví dụ ["ADMIN", "USER"])
        List<String> roles = user.getRoles() != null // Lấy danh sách mã vai trò
                ? user.getRoles().stream().map(Role::getCode).collect(Collectors.toList())
                : List.of("USER");
        userProfile.put("roles", roles); //  Đưa danh sách vai trò vào userProfile.

        Set<String> perms = user.getRoles() != null // Gom toàn bộ mã quyền từ các vai trò
                ? user.getRoles().stream()
                    .filter(r -> r.getPermissions() != null) //lọc bỏ các vai trò chưa có quyền 
                    //dùng flatMap để trải phẳng toàn bộ danh sách quyền chi tiết (Permission) của mọi vai trò thành một luồng duy nhất,
                    .flatMap(r -> r.getPermissions().stream().map(Permission::getCode))
                    .collect(Collectors.toSet()) //• gom vào Set để tự động loại bỏ các quyền bị trùng lặp.
                : Set.of();
        userProfile.put("permissions", perms);// •  Đưa danh sách quyền chi tiết này vào userProfile.


        return LoginResponse.builder() //Trả kết quả đăng nhập về cho Client
                .message("Đăng nhập thành công qua Self-IDP!")
                .provider("SELF")
                .accessToken(accessToken)
                .refreshToken(refreshTokenStr)
                .tokenType("Bearer")
                .expiresIn(jwtTokenProvider.getJwtExpirationInMs() / 1000)
                .username(user.getUsername())
                .user(userProfile)
                .build();
    }

    @Override // Xử lý đăng ký tài khoản mới vào DB nội bộ
    @Transactional // Bọc trong transaction
    public LoginResponse register(RegisterRequest request) {
        String effectiveUsername = request.getEffectiveUsername(); // lấy email làm username nếu client không gửi username.
        log.info("Processing register in SELF-IDP mode for user={}", effectiveUsername); // Ghi log

        if (userRepository.existsByUsername(effectiveUsername) || userRepository.existsByEmail(request.getEmail())) { // Kiểm tra trùng
            throw new AppException(ErrorCode.USER_EXISTED); // Trùng -> ném lỗi 409 Conflict
        }

        Set<Role> roles = new HashSet<>(); // Tập vai trò
        Optional<Role> defaultRole = roleRepository.findByCode("USER"); 
        // tìm vai trò "User" trong cột code ở bảng Role
        defaultRole.ifPresent(roles::add); //phương thức của Optional ,  Thêm vào tập vai trò nếu tồn tại

        User user = User.builder() // Tạo Entity User mới
                .username(effectiveUsername) // Gán username
                .email(request.getEmail().trim()) // Gán email
                .passwordHash(passwordEncoder.encode(request.getPassword())) // Băm mật khẩu bằng BCrypt
                .fullName(request.getFullName()) // Gán họ tên
                .phoneNumber(request.getPhoneNumber()) // Gán số điện thoại
                .authProvider("LOCAL") // Đánh dấu tài khoản nội bộ
                .locked(false) // Không khóa
                .enabled(true) // Kích hoạt
                .roles(roles) // Gán vai trò USER
                .build();

        userRepository.save(user); // Lưu xuống SQL Server

        return LoginResponse.builder() // Trả về thông báo đăng ký thành công
                .message("Đăng ký tài khoản thành công trên Self-IDP!")
                .provider("SELF")
                .username(user.getUsername())
                .build();
    }

    @Override // Làm mới Access Token bằng Refresh Token nội bộ
    @Transactional // Bọc trong transaction
    public TokenResponse refreshToken(RefreshTokenRequest request) {
        log.info("Refreshing token via Self-IDP"); // Ghi log

        String tokenStr = request.getRefreshToken(); // Lấy chuỗi Refresh Token
        if (!jwtTokenProvider.validateToken(tokenStr)) { // Kiểm tra chữ ký và hạn JWT của Refresh Token
            throw new AppException(ErrorCode.TOKEN_INVALID); // Không hợp lệ -> 401
        }

        RefreshToken refreshToken = refreshTokenRepository.findByTokenAndRevokedFalse(tokenStr) // Tìm trong DB và đảm bảo chưa bị thu hồi
                .orElseThrow(() -> new AppException(ErrorCode.TOKEN_INVALID, "Refresh token không tồn tại hoặc đã bị thu hồi"));

        if (refreshToken.getExpiresAt().isBefore(LocalDateTime.now())) { // Kiểm tra hạn sử dụng trong DB
            throw new AppException(ErrorCode.TOKEN_EXPIRED); // Hết hạn -> 401
        }

        User user = userRepository.findById(refreshToken.getUserId()) // Tìm User sở hữu token
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND)); // Không thấy -> 404


  // customUserDetails.build(user) là một phương thức tĩnh trong lớp CustomUserDetails, có nhiệm vụ chuyển đổi một đối tượng User (Entity) thành một đối tượng CustomUserDetails (cài đặt UserDetails của Spring Security).
  // Khi bạn gọi CustomUserDetails.build(user), nó sẽ thực hiện các bước sau:
  // 1. Tạo một tập hợp các GrantedAuthority từ các vai trò (Role) và quyền (Permission) của người dùng.
  // 2. Trả về một đối tượng CustomUserDetails mới, chứa thông tin người dùng và các quyền của họ, để Spring Security có thể sử dụng trong quá trình xác thực và ủy quyền.
        CustomUserDetails userDetails = CustomUserDetails.build(user);
        
        // usernamepasswordAuthenticationToken là một đối tượng Authentication chuẩn của Spring Security, chứa thông tin đăng nhập username và password.
        // Nó được gửi đến AuthenticationManager để xác thực. và lưu thông tin user , authority , authecicate = true vào SecurityContextHolder nếu xác thực thành công.
        UsernamePasswordAuthenticationToken auth =
                new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
 /// userDetail gán vào principal, null gán cho credentials, authorities là danh sách quyền của user.
 
 
 /// newAccessToken = jwtTokenProvider.generateAccessToken(auth) là gọi phương thức generateAccessToken của lớp JwtTokenProvider 
 // //để tạo ra một Access Token mới dựa trên thông tin xác thực (Authentication) vừa được tạo ra ở bước trước.
        String newAccessToken = jwtTokenProvider.generateAccessToken(auth); // Sinh Access Token mới

        return TokenResponse.builder() // Trả về Access Token mới kèm Refresh Token hiện tại
                .accessToken(newAccessToken)
                .refreshToken(tokenStr)
                .tokenType("Bearer")
                .expiresIn(jwtTokenProvider.getJwtExpirationInMs() / 1000)
                .build();
    }

    @Override // Đăng xuất ở chế độ Self-IDP: thu hồi Refresh Token trong DB
    @Transactional // Bọc trong transaction
    public void logout(LogoutRequest request) {
        log.info("Logging out from Self-IDP"); // Ghi log
        if (request != null && request.getRefreshToken() != null) { // Nếu có gửi kèm Refresh Token
            refreshTokenRepository.findByTokenAndRevokedFalse(request.getRefreshToken()) // Tìm bản ghi chưa thu hồi
                    .ifPresent(rt -> {
                        rt.setRevoked(true); // Đánh dấu đã thu hồi (revoked = true) , vô hiệu hóa việc làm mới của token này
                        refreshTokenRepository.save(rt); // Lưu lại xuống DB
                    });
        }
    }
}
