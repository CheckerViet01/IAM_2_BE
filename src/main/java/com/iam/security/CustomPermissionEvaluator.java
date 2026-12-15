package com.iam.security; // Package chứa các thành phần bảo mật

import com.iam.entity.Permission; // Entity quyền
import com.iam.entity.Role; // Entity vai trò
import com.iam.entity.User; // Entity người dùng
import com.iam.repository.UserRepository; // Repository truy vấn bảng users
import lombok.RequiredArgsConstructor; // Inject biến final
import lombok.extern.slf4j.Slf4j; // Kích hoạt logger
import org.springframework.security.access.PermissionEvaluator; // Interface chuẩn của Spring Security để xử lý hasPermission()
import org.springframework.security.core.Authentication; // Thông tin người dùng đang đăng nhập
import org.springframework.security.core.GrantedAuthority; // Quyền trong phiên đăng nhập
import org.springframework.stereotype.Component; // Đăng ký Bean

import java.io.Serializable; // Kiểu ID đối tượng
import java.util.Optional; // Đối tượng bọc giá trị có thể rỗng

@Component // Đăng ký Bean để MethodSecurityConfig gắn vào @PreAuthorize
@RequiredArgsConstructor // Inject userRepository
@Slf4j // Tạo biến log
public class CustomPermissionEvaluator implements PermissionEvaluator {

    private final UserRepository userRepository; // Repository tra cứu quyền trong DB

    @Override // Hàm chạy mỗi khi API có gắn @PreAuthorize("hasPermission('TARGET', 'ACTION')")
    public boolean hasPermission(Authentication authentication, Object targetDomainObject, Object permission) {
        if (authentication == null || !authentication.isAuthenticated() || permission == null) { // Chưa đăng nhập -> từ chối ngay
            return false;
        }

        // Ghép target và action thành mã quyền chuẩn (ví dụ: 'USER' + ':' + 'READ' = 'USER:READ')
        String requiredPermission;
        if (targetDomainObject != null && !targetDomainObject.toString().isBlank()) {
            requiredPermission = targetDomainObject + ":" + permission;
        } else {
            requiredPermission = permission.toString();
        }

        // 1. Kiểm tra nhanh qua danh sách GrantedAuthorities đang có trong Authentication
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            String auth = authority.getAuthority();
            if ("ROLE_SYSTEM_ADMIN".equalsIgnoreCase(auth) || "SYSTEM_ADMIN".equalsIgnoreCase(auth)) {
                return true; // Quản trị hệ thống (SYSTEM_ADMIN) có toàn quyền truy cập mọi API
            }
            if (auth.equalsIgnoreCase(requiredPermission)) {
                return true; // Có đúng quyền yêu cầu -> cho phép
            }
        }

        // 2. Nếu chưa thấy trong phiên, tra cứu trực tiếp từ Database IAM theo thông tin User
        String principalName = authentication.getName();
        Optional<User> userOpt = userRepository.findByUsername(principalName);
        if (userOpt.isEmpty()) {
            userOpt = userRepository.findByEmail(principalName);
        }

        if (userOpt.isEmpty()) { // Không tìm thấy user trong DB -> từ chối
            log.warn("Permission check failed: User '{}' not found in IAM database", principalName);
            return false;
        }

        User user = userOpt.get();
        if (user.isLocked() || user.isDeleted()) { // Bị khóa hoặc xóa mềm -> từ chối
            log.warn("Permission check failed: User '{}' is locked or deleted", principalName);
            return false;
        }

        // Duyệt qua tất cả các Role và Permission của User trong DB
        for (Role role : user.getRoles()) {
            if ("SYSTEM_ADMIN".equalsIgnoreCase(role.getCode())) {
                return true; // Là SYSTEM_ADMIN -> cho phép
            }
            for (Permission perm : role.getPermissions()) {
                if (perm.getCode().equalsIgnoreCase(requiredPermission)) {
                    return true; // Khớp mã quyền -> cho phép , NẾU KO CÓ THÌ NÉM RETURN FALSE , TRONG GLOBAL EXCEPTION HANDLER
                }
            }
        }

        log.debug("User '{}' does NOT have permission '{}'", principalName, requiredPermission); // Ghi log thiếu quyền
        return false; // Trả về false -> Spring Security ném AccessDeniedException (HTTP 403 Forbidden)
    }

    @Override // Hàm nạp chồng của interface PermissionEvaluator (chuyển tiếp về hàm trên)
    public boolean hasPermission(Authentication authentication, Serializable targetId, String targetType, Object permission) {
        return hasPermission(authentication, targetType, permission);
    }
}
