package com.iam.security; // Package chứa các thành phần bảo mật

import com.iam.entity.User; // Entity người dùng
import com.iam.exception.AppException; // Ngoại lệ tùy chỉnh của ứng dụng
import com.iam.exception.ErrorCode; // Danh sách mã lỗi chuẩn
import com.iam.repository.UserRepository; // Repository truy vấn bảng users
import lombok.RequiredArgsConstructor; // Tự động inject biến final
import org.springframework.security.core.userdetails.UserDetails; // Interface chuẩn đại diện user của Spring Security
import org.springframework.security.core.userdetails.UserDetailsService; // Interface nạp user của Spring Security
import org.springframework.security.core.userdetails.UsernameNotFoundException; // Ngoại lệ không tìm thấy user
import org.springframework.stereotype.Service; // Đánh dấu Service Bean
import org.springframework.transaction.annotation.Transactional; // Đảm bảo giao dịch DB

@Service // Đăng ký Bean
@RequiredArgsConstructor // Inject userRepository
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository; // Repository truy vấn DB

    @Override // Phương thức Spring Security tự gọi khi xác thực đăng nhập hoặc giải mã JWT
    @Transactional(readOnly = true) // Chỉ đọc DB nên tối ưu hiệu năng bằng readOnly = true
    public UserDetails loadUserByUsername(String usernameOrEmail) throws UsernameNotFoundException {
        // Tìm user theo username, nếu không có thì tìm tiếp theo email
        User user = userRepository.findByUsername(usernameOrEmail)
                .or(() -> userRepository.findByEmail(usernameOrEmail))
                .orElseThrow(() -> new UsernameNotFoundException("Không tìm thấy người dùng: " + usernameOrEmail));

        if (user.isLocked()) { // Nếu tài khoản đang bị khóa
            throw new AppException(ErrorCode.USER_LOCKED); // Ném lỗi USER_LOCKED
        }
        if (user.isDeleted()) { // Nếu tài khoản đã bị xóa mềm
            throw new AppException(ErrorCode.USER_DELETED); // Ném lỗi USER_DELETED
        }

        return CustomUserDetails.build(user); // Chuyển Entity User thành CustomUserDetails chứa đầy đủ quyền
    }
}
