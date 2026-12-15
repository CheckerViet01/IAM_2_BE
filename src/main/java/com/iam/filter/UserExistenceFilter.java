package com.iam.filter; // Package chứa các bộ lọc HTTP

import com.fasterxml.jackson.databind.ObjectMapper; // Chuyển đối tượng Java sang chuỗi JSON để trả lỗi trực tiếp từ Filter
import com.iam.dto.response.ApiResponse; // Chuẩn JSON trả về của hệ thống
import com.iam.entity.Permission; // Entity quyền
import com.iam.entity.Role; // Entity vai trò
import com.iam.entity.User; // Entity người dùng
import com.iam.repository.UserRepository; // Repository truy vấn bảng users
import jakarta.servlet.FilterChain; // Chuỗi Filter tiếp theo
import jakarta.servlet.ServletException; // Ngoại lệ Servlet
import jakarta.servlet.http.HttpServletRequest; // HTTP Request
import jakarta.servlet.http.HttpServletResponse; // HTTP Response
import lombok.RequiredArgsConstructor; // Tự động inject các biến final
import lombok.extern.slf4j.Slf4j; // Kích hoạt logger
import org.springframework.http.HttpStatus; // Mã trạng thái HTTP
import org.springframework.http.MediaType; // Kiểu nội dung (application/json)
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken; // Đối tượng Authentication mới chứa quyền lấy từ DB
import org.springframework.security.core.Authentication; // Interface đại diện người dùng đang xác thực
import org.springframework.security.core.GrantedAuthority; // Quyền của Spring Security
import org.springframework.security.core.authority.SimpleGrantedAuthority; // Implementation chuẩn của GrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder; // Ngữ cảnh bảo mật của Request hiện tại
import org.springframework.security.oauth2.jwt.Jwt; // Đối tượng JWT khi xác thực qua Keycloak OAuth2 Resource Server
import org.springframework.stereotype.Component; // Đăng ký Bean
import org.springframework.web.filter.OncePerRequestFilter; // Chỉ chạy 1 lần mỗi Request

import java.io.IOException; // Ngoại lệ I/O
import java.util.HashSet; // Tập hợp không trùng lặp
import java.util.Optional; // Đối tượng bọc giá trị có thể rỗng
import java.util.Set; // Interface tập hợp

/**
 * Filter đáp ứng yêu cầu cốt lõi đề bài mục 1:
 * "Dùng Bearer access token đó gắn vào các request, mỗi request kiểm tra thông tin user trong database của iam,
 * nếu database của iam có thì mới cho thực hiện request."
 */
@Component // Đăng ký Bean
@RequiredArgsConstructor // Inject userRepository
@Slf4j // Tạo biến log
public class UserExistenceFilter extends OncePerRequestFilter {

    private final UserRepository userRepository; // Repository kiểm tra User trong Database nội bộ của IAM
    private final ObjectMapper objectMapper = new ObjectMapper() // Bộ chuyển đổi Object -> JSON (hỗ trợ kiểu LocalDateTime)
            .registerModule(new com.fasterxml.jackson.datatype.jsr310.JavaTimeModule())
            .disable(com.fasterxml.jackson.databind.SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
            // tắt chế độ xuất ngày bằng dãy số timestamp để xuất ra ISO-8601 (ví dụ: "2024-06-01T12:34:56.789Z")

            
    @Override // Logic kiểm tra User trong DB IAM cho mọi Request đã có Token
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication(); 
        // Lấy thông tin xác thực từ Filter trước đó 
        //tức là kết quả do Filter giải mã Token đứng trước đó 
        // (JwtAuthenticationFilter hoặc BearerTokenAuthenticationFilter) để lại.

        // Dòng này lọc ra những request đã đăng nhập bằng Token hợp lệ để đi vào kiểm tra Database, 
        // \//đồng thời cho các request công khai (permitAll) đi qua mà không báo lỗi:
        if (authentication != null && authentication.isAuthenticated() && !"anonymousUser".equals(authentication.getPrincipal())) {
          // authentication != null: Đảm bảo đối tượng xác thực có tồn tại trong SecurityContext
           
          // authen.getpriciple : lấy ra đổi tượng định danh của người dùng hiện tại ( API đó là ai gọi )    
            //(trả lời câu hỏi: "Ai đang gọi API này?").
            String principalIdentifier = null; // Biến lưu username hoặc email trích từ token


            //Đây là cú pháp Pattern Matching của Java hiện đại,
            // Nếu là OAuth2 Jwt từ Keycloak
            // kiểm tra xem principal trong Authentication có phải là đối tượng Jwt hay không,
            // nếu đúng , thì tự động ép kiểu sang biến tên là jwt
            if (authentication.getPrincipal() instanceof Jwt jwt) {
                // bên trong jwt chứa : chứa toàn bộ các cặp key-value (gọi là claims) trong phần payload của Token Keycloak,
                //ví dụ : {
                 //"sub": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
                 //"preferred_username": "hiep_hh",
                  //"email": "hiep@gmail.com"
                  //}
                if (jwt.hasClaim("preferred_username")) { //Keycloak mặc định lưu tên đăng nhập vào trường này.
                    principalIdentifier = jwt.getClaimAsString("preferred_username");
                    //lấy giá trị của trường có tên là "preferred_username" (dưới dạng chuỗi văn bản String) 
                    // //nằm bên trong phần nội dung (Payload) của JWT Token và gán nó vào biến principalIdentifier.
                } else if (jwt.hasClaim("email")) {
                    principalIdentifier = jwt.getClaimAsString("email");
                } else {
                    principalIdentifier = jwt.getSubject();
                }
                //Khi hệ thống chạy app.idp.provider: self, JwtAuthenticationFilter đã tự giải mã Token nội bộ, 
                //nạp đối tượng CustomUserDetails từ Database và đặt vào Principal.
            } else { //Vì ở chế độ self, principal đang là CustomUserDetails (không phải Jwt) nên là nhánh này
                principalIdentifier = authentication.getName(); // Lấy trực tiếp username
            }//Khi Principal là UserDetails (CustomUserDetails), 
            //lệnh này tự động gọi customUserDetails.getUsername() và trả về trực tiếp chuỗi username (ví dụ "hiep_hh").

            if (principalIdentifier != null) { // Nếu trích xuất được định danh user
                Optional<User> userOpt = userRepository.findByUsername(principalIdentifier); // Tìm theo username
                if (userOpt.isEmpty()) {
                    userOpt = userRepository.findByEmail(principalIdentifier); // Không thấy thì tìm tiếp theo email
                }
                if (userOpt.isEmpty()) {
                    userOpt = userRepository.findByKeycloakId(principalIdentifier); // Không thấy thì tìm tiếp theo keycloakId
                }

                // 1. Kiểm tra tồn tại trong DB IAM (yêu cầu bắt buộc của Đề 2)
                if (userOpt.isEmpty()) {  // trả về lỗi http 401 Unauthorized nếu user không tồn tại trong DB IAM
                    log.warn("Blocked request: User '{}' does NOT exist in IAM database!", principalIdentifier);
                    sendErrorResponse(response, HttpStatus.UNAUTHORIZED, "Tài khoản không tồn tại trong cơ sở dữ liệu IAM Service");
                    return; // Chặn đứng Request tại đây, không cho vào Controller
                }

                User user = userOpt.get(); // Lấy đối tượng User từ DB

                // 2. Kiểm tra tài khoản có bị Admin khóa không
                if (user.isLocked()) { //trả HTTP 403 Forbidden + JSON báo tài khoản bị khóa.
                    log.warn("Blocked request: User '{}' is locked in IAM database!", principalIdentifier);
                    sendErrorResponse(response, HttpStatus.FORBIDDEN, "Tài khoản đã bị khóa trong hệ thống IAM Service");
                    return; // Chặn đứng Request
                }

                // 3. Kiểm tra tài khoản có bị xóa mềm hoặc vô hiệu hóa không
                if (user.isDeleted() || !user.isEnabled()) {  //trả HTTP 403 Forbidden + JSON báo tài khoản bị vô hiệu hóa hoặc xóa mềm.
                    log.warn("Blocked request: User '{}' is deleted or disabled!", principalIdentifier);
                    sendErrorResponse(response, HttpStatus.FORBIDDEN, "Tài khoản đã bị vô hiệu hóa hoặc bị xóa");
                    return; // Chặn đứng Request
                }

                // 4. Nạp lại toàn bộ quyền (Roles + Permissions) từ Database IAM vào Authentication để áp dụng RBAC chính xác
                Set<GrantedAuthority> authorities = new HashSet<>();
                if (user.getRoles() != null) {
                    for (Role role : user.getRoles()) {  // duyệt qua từng role của user 
                        authorities.add(new SimpleGrantedAuthority("ROLE_" + role.getCode())); // Thêm dạng ROLE_SYSTEM_ADMIN
                        //// Thêm dạng để dùng cho Dùng cho biểu thức hasRole('SYSTEM_ADMIN') hoặc hasAnyRole('SYSTEM_ADMIN', 'STAFF')
                        authorities.add(new SimpleGrantedAuthority(role.getCode())); 
                        //thêm dạng mã vai trò ko tiền tố ví dụ : System_Admin
                        //  Dòng này dùng cho hasAuthority('SYSTEM_ADMIN')
                        if (role.getPermissions() != null) {
                            //Với mỗi Role, tiếp tục duyệt qua danh sách các quyền hành động chi tiết (Permission) trực thuộc role đó.
                            for (Permission permission : role.getPermissions()) {
                                authorities.add(new SimpleGrantedAuthority(permission.getCode())); 
                              // Thêm từng quyền (VD: USER:READ)
                            } //vào chung tập authorities với Role.
                        }
                    }
                }

                // Tạo Authentication mới đã được làm giàu quyền từ DB IAM và ghi đè vào SecurityContextHolder
                UsernamePasswordAuthenticationToken enrichedAuth = new UsernamePasswordAuthenticationToken(
                        user.getUsername(), //Chuẩn hóa Principal thành chuỗi String username duy nhất cho cả 2 chế độ self và keycloak
                        authentication.getCredentials() != null ? authentication.getCredentials() : "N/A", 
                        //Giữ lại thông tin chứng thực gốc nếu có 
                        //(ở chế độ Keycloak là đối tượng Jwt; ở chế độ self lúc trước truyền null nên gán tạm chuỗi "N/A").
                        authorities
                        //Thay thế hoàn toàn quyền cũ bằng bộ Roles + Permissions mới nhất vừa nạp từ Database IAM
                );
                //Sao chép thông tin phụ của request (như địa chỉ IP client, session ID) 
                //từ authentication cũ sang enrichedAuth để không làm mất dữ liệu phục vụ ghi audit log sau này.
                enrichedAuth.setDetails(authentication.getDetails()); 

                SecurityContextHolder.getContext().setAuthentication(enrichedAuth);
            }
        }

        filterChain.doFilter(request, response); // Cho phép Request đi tiếp vào Controller
    }

    // Hàm tiện ích ghi JSON lỗi trực tiếp ra HTTP Response khi bị Filter chặn
    private void sendErrorResponse(HttpServletResponse response, HttpStatus status, String message) throws IOException {
        response.setStatus(status.value()); // Đặt mã lỗi HTTP (401 hoặc 403)
        response.setContentType(MediaType.APPLICATION_JSON_VALUE); // Kiểu trả về là JSON
        response.setCharacterEncoding("UTF-8"); // Hỗ trợ tiếng Việt

        ApiResponse<Object> apiResponse = ApiResponse.error(message); // Đóng gói theo chuẩn ApiResponse
        response.getWriter().write(objectMapper.writeValueAsString(apiResponse)); // Ghi chuỗi JSON ra response
    } // chuyển object java thành chuỗi json và ghi thẳng vào luồng phản hồi
}
