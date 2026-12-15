package com.iam.service; // Khai báo package chứa các lớp nghiệp vụ (Service)

import com.iam.dto.request.AssignRolesRequest; // DTO nhận danh sách vai trò gán cho user
import com.iam.dto.request.ChangePasswordRequest; // DTO nhận mật khẩu cũ và mới khi user tự đổi
import com.iam.dto.request.ResetPasswordRequest; // DTO nhận mật khẩu mới khi Admin reset
import com.iam.dto.request.UserCreateRequest; // DTO nhận thông tin tạo user mới
import com.iam.dto.request.UserUpdateRequest; // DTO nhận thông tin cập nhật user
import com.iam.dto.response.PageResponse; // DTO phân trang chuẩn
import com.iam.dto.response.RoleResponse; // DTO thông tin vai trò
import com.iam.dto.response.UserResponse; // DTO trả về thông tin người dùng
import com.iam.entity.Role; // Entity vai trò
import com.iam.entity.User; // Entity người dùng
import com.iam.exception.AppException; // Ngoại lệ nghiệp vụ ứng dụng
import com.iam.exception.ErrorCode; // Mã lỗi chuẩn
import com.iam.repository.RoleRepository; // Repository truy vấn bảng roles
import com.iam.repository.UserRepository; // Repository truy vấn bảng users
import lombok.RequiredArgsConstructor; // Lombok tự tạo constructor inject các biến final
import lombok.extern.slf4j.Slf4j; // Lombok tạo biến log SLF4J
import org.springframework.beans.factory.annotation.Value; // Đọc giá trị từ application.yml
import org.springframework.data.domain.Page; // Kết quả phân trang của Spring Data JPA
import org.springframework.data.domain.Pageable; // Tham số phân trang (page, size, sort)
import org.springframework.security.crypto.password.PasswordEncoder; // Bộ mã hóa BCrypt
import org.springframework.stereotype.Service; // Đánh dấu Service Bean
import org.springframework.transaction.annotation.Transactional; // Đảm bảo toàn vẹn giao dịch DB

import java.util.HashSet; // Tập hợp không trùng lặp
import java.util.List; // Danh sách
import java.util.Set; // Interface Set
import java.util.stream.Collectors; // Tiện ích Stream

@Service // Đăng ký Bean Service vào Spring Container
@RequiredArgsConstructor // Inject toàn bộ các trường final qua constructor
@Slf4j // Tạo biến log để ghi nhật ký
public class UserService {

    private final UserRepository userRepository; // Repository thao tác bảng users
    private final RoleRepository roleRepository; // Repository thao tác bảng roles
    private final RoleService roleService; // Dùng để chuyển Entity Role sang RoleResponse
    private final KeycloakAdminService keycloakAdminService; // Service gọi API đồng bộ sang Keycloak
    private final PasswordEncoder passwordEncoder; // Bộ mã hóa mật khẩu BCrypt

    @Value("${app.idp.provider:keycloak}") // Đọc chế độ IDP ('keycloak' hoặc 'self') từ application.yml
    private String idpProvider;

    public PageResponse<UserResponse> getUsers(String keyword, Pageable pageable) { // Lấy danh sách user có tìm kiếm và phân trang
        Page<User> page = userRepository.searchUsers(keyword, pageable); // Gọi JPQL tìm kiếm trong bảng users (tự lọc deleted = 0)
        return PageResponse.from(page.map(this::mapToResponse)); 
        // duyệt từng entity user trong page , chuyển đổi thành userResponse ( ẩn đi những chi tiết chạy cảm như mk , vv )
    } // from : lấy các thông tin cần thiết cho pageREspond • đóng gói vào cấu trúc JSON gọn gàng trả về cho API.


    public UserResponse getUserById(Long id) { // Xem chi tiết 1 user theo ID
        User user = userRepository.findById(id) // Tìm trong bảng users theo khóa chính id
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND)); // Không thấy thì ném lỗi 404 USER_NOT_FOUND
        return mapToResponse(user); //copy các trường thông tin an toàn và  Chuyển sang đối tượng DTO UserResponse và trả về
    }

    @Transactional // Bọc trong transaction để rollback nếu có lỗi xảy ra
    public UserResponse createUser(UserCreateRequest request) { // Tạo mới người dùng bởi Admin
        String effectiveUsername = request.getEffectiveUsername(); // Lấy username (nếu trống thì lấy email)
        if (userRepository.existsByUsername(effectiveUsername) || userRepository.existsByEmail(request.getEmail())) { // Kiểm tra trùng username hoặc email
            throw new AppException(ErrorCode.USER_EXISTED); // Trùng thì ném lỗi 409 Conflict
        }

        String keycloakId = null; // Biến lưu UUID của user trên Keycloak (nếu bật Keycloak)
        String authProvider = "LOCAL"; // Mặc định nguồn xác thực là LOCAL (Self-IDP)

        if ("keycloak".equalsIgnoreCase(idpProvider)) { // Nếu hệ thống đang bật chế độ Keycloak
            keycloakId = keycloakAdminService.createUser( // Tạo tài khoản trên Keycloak trước để lấy UUID
                    effectiveUsername, // Tên đăng nhập
                    request.getEmail().trim(), // Email đã cắt khoảng trắng
                    request.getPassword(), // Mật khẩu thô để Keycloak tự hash
                    request.getFullName() // Họ tên đầy đủ
            );
            authProvider = "KEYCLOAK"; // Đánh dấu nguồn xác thực là KEYCLOAK
        }
        /// dùng set tự tự động bỏ các vai trò bị trùng lặp 
        Set<Role> roles = new HashSet<>(); // Khởi tạo tập vai trò sẽ gán cho user
        Set<String> inputRoles = request.getEffectiveRoleCodes(); // Lấy danh sách mã vai trò từ request ví dụ: ["USER", "ADMIN"] hoặc ["ROLE_USER"]
        if (inputRoles != null && !inputRoles.isEmpty()) { // Nếu Admin có chọn vai trò
            Set<String> normalized = new HashSet<>(inputRoles); // Tạo 1 bản sao mới hashset từ inputRole , tránh làm thay đổi trực tiếp dữ liệu gốc trong request
            if (inputRoles.contains("ROLE_USER")) normalized.add("USER"); // Hỗ trợ cả mã ROLE_USER và USER
            if (inputRoles.contains("USER")) normalized.add("ROLE_USER"); // Hỗ trợ cả mã USER và ROLE_USER
            List<Role> roleList = roleRepository.findByCodeIn(normalized); // Tìm các Entity Role khớp trong DB
            //lấy lên danh sách các Entity Role có cột code khớp với bất kỳ chuỗi nào trong tập normalized
            roles.addAll(roleList); // Thêm tất cả vai trò tìm được vào tập roles
        }
        if (roles.isEmpty()) { // Nếu không truyền hoặc không tìm thấy vai trò nào
            roleRepository.findByCode("USER").ifPresent(roles::add); // Gán mặc định vai trò USER
        }

        User user = User.builder() // Khởi tạo Entity User mới
                .username(effectiveUsername) // Gán username
                .email(request.getEmail().trim()) // Gán email
                .passwordHash(request.getPassword() != null ? passwordEncoder.encode(request.getPassword()) : null) // Băm mật khẩu bằng BCrypt
                .fullName(request.getFullName()) // Gán họ tên
                .phoneNumber(request.getPhoneNumber()) // Gán số điện thoại
                .keycloakId(keycloakId) // Gán keycloakId (null nếu ở chế độ Self-IDP)
                .authProvider(authProvider) // Gán nguồn xác thực
                .locked(false) // Tài khoản không bị khóa
                .enabled(true) // Tài khoản được kích hoạt
                .roles(roles) // Gán danh sách vai trò
                .build(); // Hoàn tất tạo đối tượng User

        User saved = userRepository.save(user); // Lưu User xuống SQL Server (tự động ghi createdBy/createdAt)
        log.info("Created user: id={}, username={}, authProvider={}", saved.getId(), saved.getUsername(), authProvider); // Ghi log
        return mapToResponse(saved); // Trả về DTO UserResponse
    }

    @Transactional // Cập nhật thông tin user bởi Admin
    public UserResponse updateUser(Long id, UserUpdateRequest request) {
        User user = userRepository.findById(id) // Tìm user theo id
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND)); // Không thấy -> 404

        if (request.getFullName() != null) user.setFullName(request.getFullName().trim()); // Cập nhật họ tên nếu có gửi lên
        if (request.getPhoneNumber() != null) user.setPhoneNumber(request.getPhoneNumber().trim()); // Cập nhật SĐT nếu có gửi lên
        if (request.getAvatarUrl() != null) user.setAvatarUrl(request.getAvatarUrl().trim()); // Cập nhật link avatar nếu có gửi lên

        User updated = userRepository.save(user); // Lưu xuống DB (AuditorAware tự cập nhật updatedBy/updatedAt)
        log.info("Updated user: id={}, username={}", id, updated.getUsername()); // Ghi log
        return mapToResponse(updated); // Trả về DTO đã cập nhật
    }

    @Transactional // Xóa mềm user trong DB và đồng bộ xóa trên Keycloak
    public void deleteUser(Long id) {
        User user = userRepository.findById(id) // Tìm user theo id
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND)); // Không thấy -> 404

        if ("admin".equalsIgnoreCase(user.getUsername())) { // Chặn không cho xóa tài khoản quản trị tối cao
            throw new AppException(ErrorCode.UNAUTHORIZED, "Không thể xóa tài khoản Quản trị viên tối cao (admin)!"); // Ném lỗi 403
        }

        userRepository.delete(user); // Gọi delete() -> Hibernate chạy UPDATE users SET deleted = 1 WHERE id = ? (Xóa mềm)

        if (user.getKeycloakId() != null && !user.getKeycloakId().isBlank()) { // Nếu user có liên kết với Keycloak
            keycloakAdminService.deleteUser(user.getKeycloakId()); // Gọi Keycloak Admin API xóa user trên Keycloak
        }

        log.info("Soft-deleted user: id={}, username={}", id, user.getUsername()); // Ghi log xóa mềm thành công
    }

    @Transactional // Khóa hoặc mở khóa tài khoản user (đồng bộ cả DB và Keycloak)
    public UserResponse lockUser(Long id, boolean locked) {
        User user = userRepository.findById(id) // Tìm user theo id
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND)); // Không thấy -> 404

        if ("admin".equalsIgnoreCase(user.getUsername()) && locked) { // Cấm khóa tài khoản admin tối cao
            throw new AppException(ErrorCode.UNAUTHORIZED, "Không thể khóa tài khoản Quản trị viên tối cao (admin)!"); // Ném lỗi 403
        }

        user.setLocked(locked); // Cập nhật cờ is_locked trong DB
        User saved = userRepository.save(user); // Lưu xuống SQL Server

        if (user.getKeycloakId() != null && !user.getKeycloakId().isBlank()) { // Nếu có tài khoản trên Keycloak
            keycloakAdminService.lockUser(user.getKeycloakId(), locked); // Đồng bộ trạng thái enabled = !locked sang Keycloak
        }

        log.info("User id={} locked status updated to: {}", id, locked); // Ghi log
        return mapToResponse(saved); // Trả về thông tin user mới nhất
    }

    @Transactional // Admin đặt lại mật khẩu cho user (đồng bộ cả DB và Keycloak)
    public void resetPassword(Long id, ResetPasswordRequest request) {
        User user = userRepository.findById(id) // Tìm user theo id
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND)); // Không thấy -> 404

        user.setPasswordHash(passwordEncoder.encode(request.getNewPassword())); // Băm mật khẩu mới bằng BCrypt và lưu vào DB
        userRepository.save(user); // Lưu xuống SQL Server

        if (user.getKeycloakId() != null && !user.getKeycloakId().isBlank()) { // Nếu user có liên kết Keycloak
            keycloakAdminService.resetPassword(user.getKeycloakId(), request.getNewPassword()); // Đặt lại mật khẩu mới trên Keycloak
        }

        log.info("Reset password for user id={}, username={}", id, user.getUsername()); // Ghi log
    }

    @Transactional // Gán danh sách vai trò mới cho user (cập nhật bảng trung gian user_roles)
    public UserResponse assignRoles(Long id, AssignRolesRequest request) {
        User user = userRepository.findById(id) // Tìm user theo id ( tìm trong database)
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND)); // Không thấy -> 404

        List<Role> roles = roleRepository.findByCodeIn(request.getRoleCodes()); // requets.getrolecode là cái json mà người dùng nhập , json trả về controller và đổ vào đối tượng assignRoleReuqest
        user.setRoles(new HashSet<>(roles)); // Gán đè tập vai trò mới cho user

        User saved = userRepository.save(user); // Lưu xuống DB
        log.info("Assigned {} roles to user id={}", roles.size(), id); // Ghi log
        return mapToResponse(saved); // Trả về thông tin user kèm roles mới
    }

    @Transactional // User tự đổi mật khẩu (xác thực chặt chẽ mật khẩu cũ, đồng bộ cả DB và Keycloak)
    public void changePassword(String currentUsername, ChangePasswordRequest request) {
        User user = userRepository.findByUsername(currentUsername) // Tìm user theo username, email hoặc keycloakId
                .or(() -> userRepository.findByEmail(currentUsername))
                .or(() -> userRepository.findByKeycloakId(currentUsername))
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND)); // Không thấy -> 404

        boolean authenticatedOldPassword = false; // Cờ đánh dấu đã xác thực đúng mật khẩu cũ hay chưa

        if ("KEYCLOAK".equalsIgnoreCase(user.getAuthProvider()) || (user.getKeycloakId() != null && !user.getKeycloakId().isBlank())) { // Nếu là user Keycloak
            try {
                String loginIdentifier = user.getUsername() != null ? user.getUsername() : user.getEmail(); // Lấy tên đăng nhập
                keycloakAdminService.loginDirect(loginIdentifier, request.getOldPassword()); // Gọi Keycloak kiểm tra mật khẩu cũ
                authenticatedOldPassword = true; // Đúng mật khẩu cũ trên Keycloak
            } catch (Exception ex) { // Nếu thử username thất bại
                if (user.getEmail() != null && !user.getEmail().equalsIgnoreCase(user.getUsername())) { // Thử kiểm tra lại bằng email
                    try {
                        keycloakAdminService.loginDirect(user.getEmail(), request.getOldPassword()); // Gọi Keycloak với email
                        authenticatedOldPassword = true; // Đúng mật khẩu cũ
                    } catch (Exception ignored) {} // Sai mật khẩu thì bỏ qua để bước dưới xử lý
                }
            }
        }


  /// nếu user ko phải keyclock thì  authenticatedOldPassword = false 
  // bỏ qua cái if trên --> nhảy thẳng xuống đây kiểm tra mật khẩu cũ trong DB
        if (!authenticatedOldPassword && user.getPasswordHash() != null && !user.getPasswordHash().isBlank()) { // Nếu chưa xác thực qua Keycloak
            if (passwordEncoder.matches(request.getOldPassword(), user.getPasswordHash())) { // So khớp mật khẩu cũ với BCrypt hash trong DB
                authenticatedOldPassword = true; // Khớp mật khẩu cũ trong DB
            }
        }

        if (!authenticatedOldPassword) { // Nếu mật khẩu cũ không đúng
            throw new AppException(ErrorCode.INVALID_REQUEST, "Mật khẩu hiện tại không chính xác! Vui lòng nhập đúng mật khẩu hiện tại."); // Chặn ngay và báo lỗi 400
        }

        user.setPasswordHash(passwordEncoder.encode(request.getNewPassword())); // Băm mật khẩu mới bằng BCrypt gán cho user

        // đây là để bổ sung keylockID nếu nó thiếu trong DB (trường hợp user tự đổi mk lần đầu tiên mà chưa có keylockID trong DB)
        String kId = user.getKeycloakId(); // Lấy keycloakId hiện tại của user
        if (kId == null || kId.isBlank()) { // Nếu DB chưa lưu keycloakId
            kId = keycloakAdminService.findUserIdByUsernameOrEmail(user.getUsername(), user.getEmail()); // Thử tìm trên Keycloak
            if (kId != null) { // Nếu tìm thấy
                user.setKeycloakId(kId); // Lưu bổ sung keycloakId vào DB
            }
        }
        userRepository.save(user); // Lưu mật khẩu mới xuống SQL Server

        // đây là bước để đồng bộ mật khẩu mới sang Keycloak nếu user có tài khoản trên Keycloak
        if (kId != null && !kId.isBlank()) { // Nếu user có tài khoản trên Keycloak
            try {
                keycloakAdminService.resetPassword(kId, request.getNewPassword()); // Đổi mật khẩu đồng bộ trên Keycloak
                log.info("Successfully synced new password to Keycloak for user '{}' (id={})", currentUsername, kId); // Ghi log thành công
            } catch (Exception ex) { // Nếu đồng bộ Keycloak bị lỗi
                log.error("Failed to sync new password to Keycloak for user {}: {}", currentUsername, ex.getMessage()); // Ghi log lỗi
                throw new AppException(ErrorCode.KEYCLOAK_ERROR, "Đổi mật khẩu thất bại do không thể đồng bộ lên Keycloak: " + ex.getMessage()); // Ném lỗi để rollback DB
            }
        }

        log.info("User '{}' changed password successfully", currentUsername); // Ghi log đổi mật khẩu thành công
    }

    public UserResponse mapToResponse(User user) { // Chuyển Entity User sang DTO UserResponse (ẩn passwordHash)
        Set<RoleResponse> roleResponses = user.getRoles() != null // Nếu user có danh sách vai trò
                ? user.getRoles().stream().map(roleService::mapToResponse).collect(Collectors.toSet()) // Map từng Role sang RoleResponse
                : Set.of(); // Nếu null thì trả tập rỗng

        return UserResponse.builder() // Đóng gói toàn bộ thông tin an toàn vào UserResponse
                .id(user.getId()) // ID user
                .username(user.getUsername()) // Tên đăng nhập
                .email(user.getEmail()) // Email
                .fullName(user.getFullName()) // Họ tên
                .phoneNumber(user.getPhoneNumber()) // Số điện thoại
                .avatarUrl(user.getAvatarUrl()) // Ảnh đại diện
                .keycloakId(user.getKeycloakId()) // Keycloak UUID
                .authProvider(user.getAuthProvider()) // Nguồn xác thực
                .locked(user.isLocked()) // Trạng thái khóa
                .enabled(user.isEnabled()) // Trạng thái kích hoạt
                .lastLoginAt(user.getLastLoginAt()) // Lần đăng nhập cuối
                .roles(roleResponses) // Danh sách vai trò
                .createdAt(user.getCreatedAt()) // Thời điểm tạo
                .createdBy(user.getCreatedBy()) // Người tạo
                .updatedAt(user.getUpdatedAt()) // Thời điểm sửa cuối
                .updatedBy(user.getUpdatedBy()) // Người sửa cuối
                .build(); // Trả về UserResponse
    }
}
