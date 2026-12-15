package com.iam.security; // Package chứa các thành phần bảo mật

import com.iam.entity.User; // Entity người dùng
import lombok.AllArgsConstructor; // Tạo constructor đầy đủ tham số
import lombok.Getter; // Tạo các hàm getter
import org.springframework.security.core.GrantedAuthority; // Quyền của Spring Security
import org.springframework.security.core.authority.SimpleGrantedAuthority; // Implementation chuẩn của GrantedAuthority
import org.springframework.security.core.userdetails.UserDetails; // Interface UserDetails chuẩn của Spring Security

import java.util.Collection; // Tập hợp
import java.util.HashSet; // Tập hợp không trùng lặp
import java.util.Set; // Interface Set

@AllArgsConstructor // Constructor nhận user và authorities
@Getter // Sinh getter
public class CustomUserDetails implements UserDetails {

    private final User user; // Lưu giữ Entity User gốc để lấy id, email, fullName... khi cần
    private final Collection<? extends GrantedAuthority> authorities; // Tập hợp toàn bộ Role và Permission của User

    // Hàm tĩnh chuyển đổi từ Entity User sang CustomUserDetails
    public static CustomUserDetails build(User user) {
        Set<GrantedAuthority> authorities = new HashSet<>(); // Khởi tạo tập quyền

        if (user.getRoles() != null) { // Duyệt qua từng vai trò của User
            user.getRoles().forEach(role -> {
                // Thêm quyền dạng Role (ví dụ: ROLE_USER_MANAGER)
                authorities.add(new SimpleGrantedAuthority("ROLE_" + role.getCode()));

                // Thêm từng Permission chi tiết thuộc Role đó (ví dụ: USER:READ, USER:CREATE)
                if (role.getPermissions() != null) {
                    role.getPermissions().forEach(permission ->
                            authorities.add(new SimpleGrantedAuthority(permission.getCode()))
                    );
                }
            });
        }

        return new CustomUserDetails(user, authorities); // Trả về đối tượng CustomUserDetails hoàn chỉnh
    }

    public Long getId() { // Lấy ID user
        return user.getId();
    }

    public String getEmail() { // Lấy Email user
        return user.getEmail();
    }

    @Override // Trả về danh sách quyền cho Spring Security kiểm tra
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override // Trả về chuỗi mật khẩu đã băm BCrypt để AuthenticationManager đối chiếu
    public String getPassword() {
        return user.getPasswordHash();
    }

    @Override // Trả về tên đăng nhập
    public String getUsername() {
        return user.getUsername();
    }

    @Override // Tài khoản không bao giờ hết hạn
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override // Tài khoản chưa bị khóa nếu locked == false
    public boolean isAccountNonLocked() {
        return !user.isLocked();
    }

    @Override // Mật khẩu không hết hạn
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override // Tài khoản hợp lệ nếu đang kích hoạt (enabled) và chưa bị xóa mềm (!deleted)
    public boolean isEnabled() {
        return user.isEnabled() && !user.isDeleted();
    }
}
