package com.iam.controller; // Khai báo package chứa các REST Controller

import com.iam.dto.request.AssignRolesRequest; // DTO gán vai trò cho user
import com.iam.dto.request.ChangePasswordRequest; // DTO tự đổi mật khẩu
import com.iam.dto.request.ResetPasswordRequest; // DTO Admin reset mật khẩu
import com.iam.dto.request.UserCreateRequest; // DTO Admin tạo user mới
import com.iam.dto.request.UserUpdateRequest; // DTO Admin sửa thông tin user
import com.iam.dto.response.ApiResponse; // Chuẩn JSON trả về
import com.iam.dto.response.PageResponse; // Chuẩn phân trang
import com.iam.dto.response.UserResponse; // DTO thông tin user
import com.iam.entity.User; // Entity User
import com.iam.exception.AppException; // Ngoại lệ ứng dụng
import com.iam.exception.ErrorCode; // Mã lỗi chuẩn
import com.iam.repository.UserRepository; // Repository truy vấn bảng users
import com.iam.service.UserService; // Service xử lý nghiệp vụ User
import io.swagger.v3.oas.annotations.Operation; // Mô tả Swagger
import io.swagger.v3.oas.annotations.tags.Tag; // Nhóm Swagger
import jakarta.validation.Valid; // Kích hoạt validation DTO
import org.springframework.data.domain.Pageable; // Tham số phân trang
import org.springframework.data.web.PageableDefault; // Giá trị phân trang mặc định
import org.springframework.security.access.prepost.PreAuthorize; // Kiểm tra quyền RBAC
import org.springframework.security.core.Authentication; // Thông tin user đang đăng nhập
import org.springframework.web.bind.annotation.*; // Annotation REST

import java.io.IOException; // Ngoại lệ I/O
import java.nio.file.Files; // Thao tác file NIO
import java.nio.file.Path; // Đường dẫn file
import java.nio.file.Paths; // Tạo Path
import java.nio.file.StandardCopyOption; // Tùy chọn ghi đè file
import java.time.LocalDateTime; // Ngày giờ
import java.util.HashMap; // Map
import java.util.List; // Danh sách
import java.util.Map; // Interface Map
import java.util.Set; // Tập hợp
import java.util.stream.Collectors; // Stream

@RestController // Đánh dấu REST Controller
@RequestMapping({"/api/users", "/api/v1/users"}) // Ánh xạ đường dẫn gốc cho API Người dùng
@Tag(name = "Quản lý Người dùng (Users)", description = "Các API Quản lý tài khoản người dùng, phân quyền, khóa và reset mật khẩu")
public class UserController {

    private final UserService userService; // Service nghiệp vụ quản lý User
    private final UserRepository userRepository; // Repository truy vấn bảng users
    private final com.iam.repository.AvatarRepository avatarRepository; // Repository bảng avatars
    private final com.iam.repository.PasswordResetTokenRepository passwordResetTokenRepository; // Repository bảng OTP
    private final com.iam.service.EmailService emailService; // Service gửi mail OTP
    private final org.springframework.security.crypto.password.PasswordEncoder passwordEncoder; // Bộ mã hóa BCrypt
    private final com.iam.service.KeycloakAdminService keycloakAdminService; // Service giao tiếp Keycloak

    public UserController(UserService userService,
                          UserRepository userRepository,
                          com.iam.repository.AvatarRepository avatarRepository,
                          com.iam.repository.PasswordResetTokenRepository passwordResetTokenRepository,
                          com.iam.service.EmailService emailService,
                          org.springframework.security.crypto.password.PasswordEncoder passwordEncoder,
                          com.iam.service.KeycloakAdminService keycloakAdminService) {
        this.userService = userService;
        this.userRepository = userRepository;
        this.avatarRepository = avatarRepository;
        this.passwordResetTokenRepository = passwordResetTokenRepository;
        this.emailService = emailService;
        this.passwordEncoder = passwordEncoder;
        this.keycloakAdminService = keycloakAdminService;
    }

     // resolveUser(Authentication authentication) là một phương thức trong lớp UserController, 
     // //có nhiệm vụ xác định và lấy thông tin người dùng (User) từ đối tượng Authentication hiện tại. Nó thực hiện các bước sau:
     // 1. Kiểm tra xem đối tượng Authentication có hợp lệ hay không (không null và đã xác thực).
     // 2. Lấy tên người dùng (username) từ đối tượng Authentication.
     // 3. Sử dụng UserRepository để tìm kiếm người dùng trong cơ sở dữ liệu dựa trên username hoặc email.
     // 4. Nếu tìm thấy người dùng, trả về đối tượng User tương ứng; nếu không, ném ra ngoại lệ AppException với mã lỗi USER_NOT_FOUND.
     // Tóm lại, phương thức này giúp xác định người dùng hiện tại dựa trên thông tin xác thực và đảm bảo rằng người dùng tồn tại trong hệ thống trước khi thực hiện các hành động liên quan đến tài khoản của họ.
    private User resolveUser(Authentication authentication) {
        if (authentication == null) { // Nếu chưa xác thực
            throw new AppException(ErrorCode.UNAUTHENTICATED); // Ném lỗi 401
        }
        //String principal = authentication.getName(); // Lấy tên người dùng từ Authentication (có thể là username hoặc email)
        String principal = authentication.getName();  //lấy giá trị định danh mặc định của Spring Security.
        String username = null;
        String email = null;
        
        if (authentication.getPrincipal() instanceof org.springframework.security.oauth2.jwt.Jwt jwt) { // Nếu token là Keycloak OAuth2 Jwt
           //• Kiểm tra trong payload của token Keycloak có chứa trường preferred_username không. Nếu có thì lấy giá trị gán vào biến username.
            if (jwt.hasClaim("preferred_username")) {
                username = jwt.getClaimAsString("preferred_username"); // nếu payload của token chứa claim preferred_username thì lấy ra username
            }
            if (jwt.hasClaim("email")) { // nếu payload của token có claim email thì lấy ra email
                email = jwt.getClaimAsString("email"); // Lấy email từ claim email
            }
        }
        final String uName = username;
        final String uEmail = email;

        return userRepository.findByUsername(principal) // Tìm lần lượt theo username, email, keycloakId
                .or(() -> userRepository.findByEmail(principal))
                .or(() -> userRepository.findByKeycloakId(principal))
                .or(() -> uName != null ? userRepository.findByUsername(uName) : java.util.Optional.empty())
                .or(() -> uEmail != null ? userRepository.findByEmail(uEmail) : java.util.Optional.empty())
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND)); // Không thấy -> 404
    }

    @GetMapping("/profile") // API Xem thông tin cá nhân của chính mình
    @Operation(summary = "Lấy thông tin tài khoản đang đăng nhập")
    public ApiResponse<Map<String, Object>> getProfile(Authentication authentication) {
        User user = resolveUser(authentication); // Lấy Entity User từ token
        // rút ra đúng 1 trong 3 "mã định danh" (chuỗi ký tự)
        // // nằm bên trong principal của authentication để đem đi khớp với 3 cột tương ứng trong bảng users:
        // • username (tên đăng nhập)
        // • email (địa chỉ email)
        // • keycloakId (mã định danh Keycloak) -- nếu dùng keyclock

        Map<String, Object> profile = new HashMap<>(); // Đóng gói thông tin cá nhân (ẩn passwordHash)
        //Lần lượt lấy dữ liệu từ đối tượng user đang nằm trong RAM và đưa vào profile với các key tương ứng.
        profile.put("id", user.getId()); // ID user
        profile.put("username", user.getUsername()); // Tên đăng nhập
        profile.put("email", user.getEmail()); // Email
        profile.put("fullName", user.getFullName()); // Họ tên
        profile.put("phoneNumber", user.getPhoneNumber()); // Số điện thoại
        profile.put("avatarUrl", user.getAvatarUrl()); // Link ảnh đại diện
        profile.put("authProvider", user.getAuthProvider()); // Nguồn xác thực (LOCAL / KEYCLOAK)
        profile.put("isActive", user.isEnabled() && !user.isDeleted()); // Trạng thái kích hoạt
        profile.put("isLocked", user.isLocked()); // Trạng thái khóa
        profile.put("deleted", user.isDeleted()); // Trạng thái xóa mềm
        profile.put("twoFactorEnabled", user.isTwoFactorEnabled()); // Trạng thái 2FA
        profile.put("twoFactorMethod", "EMAIL"); // Phương thức 2FA
        profile.put("createdAt", user.getCreatedAt()); // Ngày tạo tài khoản

        // vào role_user lấy userID --> so với roleiD tương ứng , rồi sang bảng role với id kia so cột code để lấy ra roleCode (ví dụ: SYSTEM_ADMIN, USER_MANAGER, USER_VIEWER)
        List<String> roleCodes = user.getRoles() != null // Lấy danh sách mã vai trò
                ? user.getRoles().stream().map(r -> r.getCode()).collect(Collectors.toList())
                : List.of();
        profile.put("roles", roleCodes); // Gắn vào profile

        // tương tự ví dụ bảng user_role có userid = 4 , roleid = 3 --> sang tiếp bảng role --> id 3 ở cột code là User 
        //sang tiếp role_permisson ---> roleid = 3 --> so sang permision-ID = 21 
        // sang tiếp bảng permission --> id 21 ở cột code là CONTRACT:CHƠI_GÁI_18_KO_ĐI_TÙ
        // Flatmap -- có nhiều roleID --> nhiều permissionID --> nhiều permissionCode -- gom hết lại thành 1 hàng 1 luồng 
        // rồi gán vào profile.put("permissions", permissions) dưới dạng key permission để trả về cho Frontend


        Set<String> permissions = user.getRoles() != null // Gom danh sách mã quyền từ các vai trò
                ? user.getRoles().stream()
                    .filter(r -> r.getPermissions() != null) // gạt bỏ những vai trò k có danh sách quyền 
                    .flatMap(r -> r.getPermissions().stream().map(p -> p.getCode())) 
                    .collect(Collectors.toSet())  // gom hết vào 1 kiểu set String, tự động xóa các mã quyền trùng nhau 
                : Set.of(); // nếu k có cái nào trả về 1 danh sách rỗng
        profile.put("permissions", permissions); // Gắn vào profile

        return ApiResponse.ok(profile); // Trả về 1 đối tượng JSON profile chuẩn hóa gửi về frond end
    }
// ĐỀ 2 : XEM FULL DANH SÁCH USER ĐANG CÓ ( CÓ CẢ TÌM KIẾM VÀ PHÂN TRANG)
    @GetMapping // API Admin: Xem danh sách người dùng tất cả người dùng luôn (có tìm kiếm và phân trang)
    @PreAuthorize("hasPermission('USER', 'READ')") // Bắt buộc có quyền USER:READ hoặc SYSTEM_ADMIN
    @Operation(summary = "Xem danh sách người dùng (hỗ trợ tìm kiếm theo từ khóa và phân trang)")
    public ApiResponse<PageResponse<UserResponse>> getUsers(
            @RequestParam(required = false) String keyword, //Báo cho Spring Boot biết hãy lấy giá trị của tham số có tên keyword từ URL , (ví dụ: /api/users?keyword=nguyen).
            @PageableDefault(size = 10) Pageable pageable) { ///Dùng để xử lý phân trang (Pagination) và sắp xếp (Sorting) dữ liệu tự động trong Spring Data JPA.
        return ApiResponse.ok(userService.getUsers(keyword, pageable)); // Gọi Service lấy danh sách
    }  // lấy đối tượng userRespond ở tầng service , bộc trong apiRespond --> thư việc jackson tự động dịch đôí tượng java thành chuỗi JSON gửi về cho Frondent


// ĐỀ 2 : XEM CHI TIẾT NGƯỜI DÙNG 1 NGƯỜI THEO ID 
    @GetMapping("/{id}") // API Admin: Xem chi tiết 1 người dùng theo ID
    @PreAuthorize("hasPermission('USER', 'READ')") // Kiểm tra quyền USER:READ
    @Operation(summary = "Xem thông tin chi tiết của người dùng")
    public ApiResponse<UserResponse> getUserById(@PathVariable Long id) { // Lấy id từ URL
        return ApiResponse.ok(userService.getUserById(id)); // Gọi Service lấy chi tiết user
    }

// ĐỀ 2 : TẠO NGƯỜI DÙNG MỚI 
    @PostMapping // API Admin: Tạo mới người dùng (tự động đồng bộ Keycloak nếu bật)
    @PreAuthorize("hasPermission('USER', 'CREATE')") // Kiểm tra quyền USER:CREATE
    @Operation(summary = "Tạo mới người dùng (Tự động đồng bộ sang Keycloak nếu bật Keycloak)")
    public ApiResponse<UserResponse> createUser(@Valid @RequestBody UserCreateRequest request) { // Validate body
        return ApiResponse.ok("Tạo người dùng thành công", userService.createUser(request)); // Gọi Service tạo user
    }

    @PutMapping("/{id}") // API Admin: Cập nhật thông tin người dùng
    @PreAuthorize("hasPermission('USER', 'UPDATE')") // Kiểm tra quyền USER:UPDATE
    @Operation(summary = "Cập nhật thông tin người dùng")
    public ApiResponse<UserResponse> updateUser(
            @PathVariable Long id, // ID user cần sửa
            @Valid @RequestBody UserUpdateRequest request) { // Dữ liệu sửa
        return ApiResponse.ok("Cập nhật thông tin thành công", userService.updateUser(id, request)); // Gọi Service cập nhật
    }


// ĐỀ 2 : XÓA MỀM NGƯỜI DÙNG 
    @DeleteMapping("/{id}") // API Admin: Xóa mềm người dùng (deleted = 1)
    @PreAuthorize("hasPermission('USER', 'DELETE')") // Kiểm tra quyền USER:DELETE
    @Operation(summary = "Xóa mềm người dùng (Sử dụng trường deleted)")
    public ApiResponse<Void> deleteUser(@PathVariable Long id) { // ID user cần xóa
        userService.deleteUser(id); // Gọi Service xóa mềm
        return ApiResponse.ok("Xóa mềm người dùng thành công", null); // Trả về kết quả
    }

    // ĐỀ 2 : KHÓA / MỞ KHÓA NGƯỜI DÙNG 
    @PatchMapping("/{id}/lock") // API Admin: Khóa/Mở khóa user qua query param ?locked=true/false
    @PreAuthorize("hasPermission('USER', 'LOCK')") // Kiểm tra quyền USER:LOCK
    @Operation(summary = "Khóa hoặc Mở khóa tài khoản người dùng (Đồng bộ sang Keycloak)")
    public ApiResponse<UserResponse> lockUser(
            @PathVariable Long id, // ID user để admin biết đang muốn tác động lên user nào 
            @RequestParam boolean locked) { // • Rút trích tham số truy vấn (Query Parameter) nằm phía sau dấu ? trên URL. xem khóa hay ko khóa
        String msg = locked ? "Khóa tài khoản thành công" : "Mở khóa tài khoản thành công"; // Thông báo tương ứng
        return ApiResponse.ok(msg, userService.lockUser(id, locked)); // Gọi Service khóa/mở khóa
    }
// ĐỀ 2 : KHÓA HOẶC MỞ KHÓA NGƯỜI DÙNG NHƯNG DÙNG BODY JSON NHẬP ĐỂ TEST 
    @PutMapping("/{id}/status") // API Admin: Khóa/Mở khóa hỗ trợ body JSON { "locked": true } từ Frontend
    @PreAuthorize("hasPermission('USER', 'LOCK')") // Kiểm tra quyền USER:LOCK
    @Operation(summary = "Cập nhật trạng thái khóa/mở khóa cho Frontend")
    public ApiResponse<UserResponse> updateStatus(
            @PathVariable Long id, // ID user
            @RequestBody Map<String, Object> body) { // Đọc JSON body
        boolean locked = body.containsKey("locked") ? Boolean.parseBoolean(body.get("locked").toString()) : false; // Lấy cờ locked
        return ApiResponse.ok("Cập nhật trạng thái thành công", userService.lockUser(id, locked)); // Gọi Service xử lý
    }
//// ĐỀ 2 : RESET ĐẶT LẠI MẬT KHẨU ( ĐỔI MẬT KHẨU NGƯỜ DÙNG CỦA ADMIN)
    @PostMapping("/{id}/reset-password") // API Admin: Reset mật khẩu cho user
    @PreAuthorize("hasPermission('USER', 'RESET_PASSWORD')") // Kiểm tra quyền USER:RESET_PASSWORD
    @Operation(summary = "Reset mật khẩu cho người dùng (Đồng bộ sang Keycloak)")
    public ApiResponse<Void> resetPassword(
            @PathVariable Long id, // ID user để admin biết đó là user nào 
            @Valid @RequestBody ResetPasswordRequest request) { // Mật khẩu mới
        userService.resetPassword(id, request); // Gọi Service reset mật khẩu
        return ApiResponse.ok("Đặt lại mật khẩu thành công", null); // Trả về kết quả
    }
//// ĐỀ 2 : CHỨC NĂNG GÁN VAI TRÒ CHO USER ( CHỈ ADMIN MỚI CÓ QUYỀN LÀM )
    @PostMapping("/{id}/roles") // API Admin: Gán vai trò cho user bằng danh sách roleCodes
    @PreAuthorize("hasPermission('USER', 'ASSIGN_ROLE')") // Kiểm tra quyền USER:ASSIGN_ROLE
    @Operation(summary = "Gán vai trò cho người dùng")
    public ApiResponse<UserResponse> assignRoles(
            @PathVariable Long id, // TÌM ID THEO URL để xác định thằng admin đang áp dụng lên user nào 
            @Valid @RequestBody AssignRolesRequest request) { // Danh sách mã vai trò
        return ApiResponse.ok("Gán vai trò cho người dùng thành công", userService.assignRoles(id, request)); // Gọi Service gán vai trò
    }

    @PutMapping("/{id}/roles") // API Admin: Gán vai trò hỗ trợ format { "roles": [...] } từ Frontend
    @PreAuthorize("hasPermission('USER', 'ASSIGN_ROLE')") // Kiểm tra quyền USER:ASSIGN_ROLE
    @Operation(summary = "Gán vai trò cho người dùng (Hỗ trợ định dạng body của Frontend)")
    public ApiResponse<UserResponse> assignRolesPut(
            @PathVariable Long id, // ID user
            @RequestBody Map<String, Object> body) { // Đọc JSON body
        List<String> roles = (List<String>) body.get("roles"); // Lấy danh sách mã vai trò
        AssignRolesRequest req = AssignRolesRequest.builder() // Đóng gói thành AssignRolesRequest
                .roleCodes(roles != null ? Set.copyOf(roles) : Set.of())
                .build();
        return ApiResponse.ok("Gán vai trò cho người dùng thành công", userService.assignRoles(id, req)); // Gọi Service gán vai trò
    }

    
//  ------------------chức năng đổi mật khẩu - đề 1 ----( khi đã đăng nhập thành công , đổi mk bên trong )-----------------------
    @PostMapping("/change-password") // API User tự đổi mật khẩu (hỗ trợ cả Keycloak & Self-IDP)
    @Operation(summary = "User tự đổi mật khẩu (Tính năng nâng cao - Hỗ trợ cả Keycloak và Self-IDP)")
    public ApiResponse<Void> changePassword(
            Authentication authentication, // Thông tin user đang đăng nhập
            @Valid @RequestBody ChangePasswordRequest request) { // Mật khẩu cũ và mật khẩu mới
        User user = resolveUser(authentication); // Xác định user từ token
        userService.changePassword(user.getUsername(), request); // Gọi Service kiểm tra mật khẩu cũ và đổi mật khẩu
        return ApiResponse.ok("Đổi mật khẩu thành công", null); // Trả về kết quả

    }
   //------------------ cập nhập profile thông tin cá nhân -- đề số 1 ---------------------------//
    @PutMapping("/profile") // API User tự cập nhật thông tin cá nhân
    @Operation(summary = "Cập nhật hồ sơ tài khoản hiện tại")
    public ApiResponse<Map<String, Object>> updateProfile(
            Authentication authentication, // Thông tin user đang đăng nhập
            @RequestBody Map<String, Object> body) { // Dữ liệu cập nhật (fullName, phoneNumber)
        User user = resolveUser(authentication); // Lấy user từ token

        if (body.containsKey("fullName") && body.get("fullName") != null) { // Nếu có gửi fullName
            user.setFullName(body.get("fullName").toString().trim()); // Cập nhật họ tên
        }
        if (body.containsKey("phoneNumber") && body.get("phoneNumber") != null) { // Nếu có gửi phoneNumber
            user.setPhoneNumber(body.get("phoneNumber").toString().trim()); // Cập nhật số điện thoại
        }
        userRepository.save(user); // Lưu xuống DB (AuditorAware tự ghi updatedBy)

        return getProfile(authentication); // Trả về profile mới nhất
    }

    @PostMapping("/avatar") // API Tải lên ảnh đại diện
    @Operation(summary = "Tải lên ảnh đại diện")
    @org.springframework.transaction.annotation.Transactional // Bọc trong transaction
    public ApiResponse<Map<String, Object>> uploadAvatar(
            Authentication authentication, // User đang đăng nhập
            @RequestParam(value = "file", required = true) org.springframework.web.multipart.MultipartFile file) { // File ảnh gửi lên
        if (file == null || file.isEmpty()) { // Nếu file rỗng
            throw new AppException(ErrorCode.INVALID_REQUEST, "Tệp ảnh không hợp lệ hoặc rỗng"); // Báo lỗi 400
        }
        User user = resolveUser(authentication); // Lấy user từ token

        try {
            Path uploadDir = Paths.get("uploads", "avatars"); // Đường dẫn thư mục lưu ảnh uploads/avatars
            if (!Files.exists(uploadDir)) { // Nếu thư mục chưa tồn tại
                Files.createDirectories(uploadDir); // Tạo mới thư mục
            }

            String originalName = file.getOriginalFilename() != null ? file.getOriginalFilename() : "avatar.png"; // Lấy tên file gốc
            String cleanName = originalName.replaceAll("[^a-zA-Z0-9.-]", "_"); // Thay ký tự đặc biệt bằng "_"
            String storedFileName = "u" + user.getId() + "_" + System.currentTimeMillis() + "_" + cleanName; // Tạo tên file duy nhất tránh ghi đè
            Path targetPath = uploadDir.resolve(storedFileName); // Đường dẫn file đích trên ổ đĩa

            Files.copy(file.getInputStream(), targetPath, StandardCopyOption.REPLACE_EXISTING); // Lưu file xuống ổ đĩa

            String avatarUrl = "/uploads/avatars/" + storedFileName; // Đường dẫn URL truy cập ảnh

            avatarRepository.resetCurrentAvatars(user.getId()); // Đặt tất cả ảnh cũ của user thành current = false

            com.iam.entity.Avatar avatar = com.iam.entity.Avatar.builder() // Tạo bản ghi lịch sử ảnh mới
                    .userId(user.getId()) // ID user
                    .fileName(storedFileName) // Tên file đã lưu
                    .originalFileName(originalName) // Tên file gốc
                    .fileUrl(avatarUrl) // URL ảnh
                    .fileSizeBytes(file.getSize()) // Kích thước file
                    .current(true) // Đánh dấu là ảnh đại diện hiện tại
                    .uploadedAt(LocalDateTime.now()) // Thời điểm upload
                    .deleted(false) // Chưa xóa
                    .build();
            avatarRepository.save(avatar); // Lưu vào bảng avatars

            user.setAvatarUrl(avatarUrl); // Cập nhật link avatar mới vào bảng users
            userRepository.save(user); // Lưu user

            return ApiResponse.ok("Tải ảnh đại diện thành công", Map.of("avatarUrl", avatarUrl)); // Trả về URL ảnh mới
        } catch (IOException e) { // Nếu có lỗi đọc/ghi file
            throw new AppException(ErrorCode.INTERNAL_SERVER_ERROR, "Lỗi khi lưu tệp ảnh: " + e.getMessage()); // Báo lỗi 500
        }
    }

    @GetMapping("/avatars") // API Lấy danh sách lịch sử ảnh đại diện của người dùng
    @Operation(summary = "Lấy danh sách lịch sử avatar")
    public ApiResponse<List<Map<String, Object>>> getAvatars(Authentication authentication) {
        User user = resolveUser(authentication); // Lấy user từ token

        List<com.iam.entity.Avatar> avatars = avatarRepository.findByUserIdAndDeletedFalseOrderByUploadedAtDesc(user.getId()); // Lấy danh sách ảnh mới nhất trước
        List<Map<String, Object>> result = avatars.stream().map(av -> { // Chuyển từng bản ghi Avatar sang Map JSON
            Map<String, Object> item = new HashMap<>();
            item.put("id", av.getId());
            item.put("fileName", av.getFileName());
            item.put("originalFileName", av.getOriginalFileName());
            item.put("fileUrl", av.getFileUrl());
            item.put("fileSizeBytes", av.getFileSizeBytes());
            item.put("isCurrent", av.isCurrent());
            item.put("uploadedAt", av.getUploadedAt());
            return item;
        }).collect(Collectors.toList());

        return ApiResponse.ok(result); // Trả về danh sách ảnh
    }

    @PostMapping("/2fa/request-enable") // API Yêu cầu bật bảo vệ 2FA: gửi mã OTP về Gmail
    @Operation(summary = "Yêu cầu kích hoạt 2FA")
    @org.springframework.transaction.annotation.Transactional
    public ApiResponse<String> requestEnable2fa(Authentication authentication) {
        User user = resolveUser(authentication); 
        //User user = resolveUser(authentication); resolveUser(authentication) là một phương thức trong lớp UserController,
        // // có nhiệm vụ xác định và lấy thông tin người dùng (User) từ đối tượng Authentication hiện tại. Nó thực hiện các bước sau:
        //1. Kiểm tra xem đối tượng Authentication có hợp lệ hay không (không null và đã xác thực).
        //2. Lấy tên người dùng (username) từ đối tượng Authentication.
        //3. Sử dụng UserRepository để tìm kiếm người dùng trong cơ sở dữ liệu dựa trên username hoặc email.
        //4. Nếu tìm thấy người dùng, trả về đối tượng User tương ứng; nếu không, ném ra ngoại lệ AppException với mã lỗi USER_NOT_FOUND.
        //Tóm lại, phương thức này giúp xác định người dùng hiện tại dựa trên thông tin xác thực và đảm bảo rằng người dùng tồn tại trong hệ thống trước khi

        String otp = String.format("%06d", new java.util.Random().nextInt(1000000)); // Sinh OTP 6 chữ số
        String tokenStr = "2FA_ENABLE:" + user.getId() + ":" + otp; // Tiền tố "2FA_ENABLE:" phân biệt loại OTP

        com.iam.entity.PasswordResetToken token = com.iam.entity.PasswordResetToken.builder() // Tạo bản ghi OTP
                .userId(user.getId())
                .token(tokenStr)
                .expiresAt(LocalDateTime.now().plusMinutes(5)) // Hết hạn sau 5 phút
                .used(false)
                .build();
        passwordResetTokenRepository.save(token); // Lưu xuống DB

        emailService.sendOtpEmail( // Gửi email OTP kích hoạt 2FA
                user.getEmail(),
                otp,
                "Mã OTP Kích Hoạt Bảo Mật 2FA - IAM Verse",
                "Kích Hoạt Bảo Vệ 2 Bước (2FA)",
                "Bạn đang yêu cầu kích hoạt lá chắn bảo mật xác thực 2 bước (2FA) qua Email cho tài khoản <strong>" + user.getEmail() + "</strong>."
        );

        return ApiResponse.ok("Mã OTP kích hoạt 2FA đã được gửi về email " + user.getEmail(), otp); // Trả về thông báo
    }

    @PostMapping("/2fa/confirm-enable") // API Xác nhận mã OTP để chính thức bật 2FA
    @Operation(summary = "Xác nhận kích hoạt 2FA")
    //@requestbody : hứng dữ liệu JSON từ body của request và chuyển thành một Map , mà k cần tạo dto riêng 
    @org.springframework.transaction.annotation.Transactional  //gom nhiều thao tác database thành 1 gói thống nhất ("được ăn cả, ngã về không").
    public ApiResponse<String> confirmEnable2fa(Authentication authentication, @RequestBody Map<String, Object> body) {
        String otpCode = body != null ? (String) body.get("otpCode") : null; // Lấy mã OTP người dùng nhập
        if (otpCode == null || otpCode.trim().length() != 6) { // Kiểm tra đúng 6 chữ số
            throw new AppException(ErrorCode.INVALID_REQUEST, "Mã OTP phải gồm 6 chữ số");
        }

        User user = resolveUser(authentication); // Lấy user từ token

        String expectedToken = "2FA_ENABLE:" + user.getId() + ":" + otpCode.trim(); // Chuỗi OTP cần tìm
        com.iam.entity.PasswordResetToken token = passwordResetTokenRepository.findByTokenAndUsedFalse(expectedToken) // Tìm trong DB
                .orElseThrow(() -> new AppException(ErrorCode.INVALID_REQUEST, "Mã OTP không chính xác hoặc đã hết hạn!"));

        if (token.getExpiresAt().isBefore(LocalDateTime.now())) { // Kiểm tra hạn 5 phút
            throw new AppException(ErrorCode.INVALID_REQUEST, "Mã OTP đã hết hạn, vui lòng yêu cầu mã mới!");
        }

        token.setUsed(true); // Đánh dấu OTP đã dùng
        passwordResetTokenRepository.save(token); // Lưu DB

        user.setTwoFactorEnabled(true); // Bật cờ twoFactorEnabled = true cho tài khoản
        userRepository.save(user); // Lưu DB

        return ApiResponse.ok("Kích hoạt 2FA thành công! Lá chắn bảo vệ đã được bật 🛡️", "SUCCESS"); // Trả kết quả
    }

    @PostMapping("/2fa/disable") // API Tắt 2FA (bắt buộc nhập đúng mật khẩu xác nhận)
    @Operation(summary = "Tắt 2FA")
    @org.springframework.transaction.annotation.Transactional
    public ApiResponse<String> disable2fa(Authentication authentication, @RequestBody Map<String, Object> body) {
        String password = body != null ? (String) body.get("password") : null; // Lấy mật khẩu xác nhận mà người dùng nhập từ json body
        if (password == null || password.isBlank()) {
            throw new AppException(ErrorCode.INVALID_REQUEST, "Vui lòng nhập mật khẩu xác nhận");
        }

        User user = resolveUser(authentication); // Lấy user từ token

        boolean authenticated = false; // Cờ xác nhận đúng mật khẩu
        if (user.getPasswordHash() != null && !user.getPasswordHash().isBlank()) { // Kiểm tra với BCrypt hash trong DB
            if (passwordEncoder.matches(password, user.getPasswordHash())) {
                authenticated = true;
            }
        }
        if (!authenticated) { // Nếu chưa xác thực qua DB -> thử kiểm tra trực tiếp với Keycloak
            try {
                String loginIdentifier = user.getUsername() != null ? user.getUsername() : user.getEmail();
                keycloakAdminService.loginDirect(loginIdentifier, password);
                authenticated = true;
            } catch (Exception ex) {
                if (user.getEmail() != null && !user.getEmail().equalsIgnoreCase(user.getUsername())) {
                    try {
                        keycloakAdminService.loginDirect(user.getEmail(), password);
                        authenticated = true;
                    } catch (Exception ignored) {}
                }
            }
        }

        if (!authenticated) { // Nếu mật khẩu sai -> ném lỗi 401
            throw new AppException(ErrorCode.INVALID_CREDENTIALS, "Mật khẩu xác nhận không chính xác!");
        }

        user.setTwoFactorEnabled(false); // Tắt cờ 2FA
        userRepository.save(user); // Lưu DB

        return ApiResponse.ok("Đã tắt bảo vệ 2FA thành công.", "SUCCESS"); // Trả kết quả
    }

    @GetMapping("/activity-logs") // API Lấy nhật ký hoạt động mẫu cho Dashboard
    @Operation(summary = "Lấy nhật ký hoạt động của tài khoản")
    public ApiResponse<PageResponse<Map<String, Object>>> getActivityLogs(
            Authentication authentication,
            @PageableDefault(size = 10) Pageable pageable) {
        List<Map<String, Object>> logs = List.of( // Danh sách nhật ký mẫu
                Map.of(
                        "id", 1,
                        "action", "Đăng nhập hệ thống (SSO/Password)",
                        "status", "SUCCESS",
                        "ipAddress", "127.0.0.1",
                        "userAgent", "Chrome / Angular Dashboard",
                        "details", "Xác thực thành công",
                        "createdAt", java.time.LocalDateTime.now()
                )
        );
        PageResponse<Map<String, Object>> pageResponse = PageResponse.<Map<String, Object>>builder() // Đóng gói PageResponse
                .content(logs)
                .pageNumber(0)
                .pageSize(10)
                .totalElements(1)
                .totalPages(1)
                .first(true)
                .last(true)
                .build();
        return ApiResponse.ok(pageResponse); // Trả về kết quả
    }
}
