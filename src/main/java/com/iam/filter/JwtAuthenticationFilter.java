package com.iam.filter; // Package chứa các bộ lọc HTTP

import com.iam.security.CustomUserDetails; // Đối tượng UserDetails tùy chỉnh chứa thông tin User và quyền
import com.iam.security.CustomUserDetailsService; // Service load User từ Database
import com.iam.security.JwtTokenProvider; // Lớp tạo và xác thực JWT nội bộ
import jakarta.servlet.FilterChain; // Chuỗi Filter tiếp theo
import jakarta.servlet.ServletException; // Ngoại lệ Servlet
import jakarta.servlet.http.HttpServletRequest; // HTTP Request
import jakarta.servlet.http.HttpServletResponse; // HTTP Response
import lombok.RequiredArgsConstructor; // Tự động inject các biến final
import lombok.extern.slf4j.Slf4j; // Kích hoạt logger
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken; // Đối tượng Authentication chuẩn của Spring Security
import org.springframework.security.core.context.SecurityContextHolder; // Nơi lưu trữ thông tin người dùng đã xác thực cho Request hiện tại
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource; // Gắn thêm thông tin IP/Session của Request vào Authentication
import org.springframework.stereotype.Component; // Đăng ký Bean
import org.springframework.util.StringUtils; // Tiện ích kiểm tra chuỗi
import org.springframework.web.filter.OncePerRequestFilter; // Đảm bảo chỉ chạy 1 lần mỗi Request

import java.io.IOException; // Ngoại lệ I/O

@Component // Đăng ký Bean
@RequiredArgsConstructor // Inject tokenProvider và userDetailsService
@Slf4j // Tạo biến log
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtTokenProvider tokenProvider; // Bộ giải mã và kiểm tra chữ ký JWT nội bộ
    private final CustomUserDetailsService userDetailsService; // Bộ nạp User từ DB

    @org.springframework.beans.factory.annotation.Value("${app.idp.provider:keycloak}") // Đọc chế độ IDP từ application.yml
    private String idpProvider;

    @Override // Quy định khi nào KHÔNG chạy Filter này
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return "keycloak".equalsIgnoreCase(idpProvider); // Nếu đang bật chế độ Keycloak thì bỏ qua Filter này (để OAuth2 Resource Server xử lý)
    } // vì đang là self thì trả về false để chạy Filter này, còn đang là keycloak thì trả về true để bỏ qua Filter này

    @Override // Logic chính xác thực Bearer JWT ở chế độ Self-IDP
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        try {
            String jwt = getJwtFromRequest(request); // Lấy chuỗi JWT từ Header Authorization

            if (StringUtils.hasText(jwt) && tokenProvider.validateToken(jwt)) { // Nếu có token và token hợp lệ (đúng chữ ký, còn hạn)
                String username = tokenProvider.getUsernameFromToken(jwt); 
                // Bóc tách username (subject) từ bên trong payload củaJWT

                //Query bảng users trong DB lấy đối tượng CustomUserDetails cùng danh sách quyền.
                CustomUserDetails userDetails = (CustomUserDetails) userDetailsService.loadUserByUsername(username); // Tải thông tin User & quyền từ DB



//• Gói username (principal) và password (credentials) thành một đối tượng Authentication gửi cho AuthenticationManager đối chiếu.
//• Lưu trạng thái sau khi xác thực: Khi xác thực thành công, nó giữ thông tin user, quyền hạn (authorities) 
// và trạng thái authenticated = true trong SecurityContextHolder.
                UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken( // Tạo đối tượng xác thực
                        userDetails, null, userDetails.getAuthorities() // Truyền userDetails và danh sách quyền (Roles + Permissions)
                );
                authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request)); // Gắn chi tiết request (IP...)

                SecurityContextHolder.getContext().setAuthentication(authentication); // Lưu vào SecurityContextHolder để Spring Security biết Request đã đăng nhập
            }     // ghi nhận phiên request này đã xác thực thành công với userDetails và quyền của user đó
        } catch (Exception ex) { // Nếu token lỗi hoặc user không hợp lệ
            log.warn("Cannot set user authentication in self JWT filter: {}", ex.getMessage()); // Ghi log cảnh báo (không ném lỗi ở đây để Filter sau xử lý 401)
        }

        filterChain.doFilter(request, response); // Cho phép Request đi tiếp tới UserExistenceFilter
    }  

    // Hàm tách chuỗi JWT sau tiền tố "Bearer "
    private String getJwtFromRequest(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization"); // Đọc giá trị Header Authorization
        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) { // Kiểm tra đúng chuẩn "Bearer <token>"
            return bearerToken.substring(7); // Cắt bỏ 7 ký tự "Bearer " để lấy nguyên chuỗi token
        }
        return null; // Trả về null nếu không có token
    }
}
