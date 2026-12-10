package com.iam.security; // Package chứa các thành phần bảo mật

import io.jsonwebtoken.Claims; // Chứa các thông tin (payload) bên trong JWT
import io.jsonwebtoken.Jwts; // Lớp chính của thư viện JJWT để tạo và giải mã token
import io.jsonwebtoken.security.Keys; // Tạo khóa bí mật chuẩn HMAC-SHA
import lombok.extern.slf4j.Slf4j; // Kích hoạt logger
import org.springframework.beans.factory.annotation.Value; // Đọc cấu hình từ application.yml
import org.springframework.security.core.Authentication; // Thông tin người dùng đã xác thực
import org.springframework.security.core.GrantedAuthority; // Quyền của người dùng
import org.springframework.stereotype.Component; // Đăng ký Bean

import javax.crypto.SecretKey; // Khóa bí mật dùng ký JWT
import java.nio.charset.StandardCharsets; // Bộ mã UTF-8
import java.util.Date; // Đối tượng thời gian
import java.util.HashMap; // Map chứa claims
import java.util.Map; // Interface Map
import java.util.function.Function; // Hàm trích xuất claim
import java.util.stream.Collectors; // Hỗ trợ nối chuỗi từ Stream

@Component // Đăng ký Bean
@Slf4j //• Annotation của thư viện Lombok giúp tự động tạo ra biến log để ghi nhật ký hệ thống (log.warn(...)).
public class JwtTokenProvider {

    @Value("${app.jwt.secret}") // Chuỗi khóa bí mật đọc từ application.yml , chỉ server của mình biết chuỗi này 
    private String jwtSecret;  // để kí và xác minh chữ ký JWT (HMAC-SHA256) nhằm đảm bảo token không bị giả mạo.

    @Value("${app.jwt.expiration:3600000}") //Đọc thời gian sống của Access Token (tính bằng mili-giây)
    private long jwtExpirationInMs;

    @Value("${app.jwt.refresh-expiration:604800000}") // Thời hạn Refresh Token (mặc định 7 ngày = 604,800,000 ms)
    private long refreshExpirationInMs;

    // Tạo đối tượng SecretKey từ chuỗi jwtSecret để ký và xác minh chữ ký JWT
    private SecretKey getSigningKey() {
        byte[] keyBytes = jwtSecret.getBytes(StandardCharsets.UTF_8);  // chuyển chuỗi jwtSecret thành mảng byte theo chuẩn UTF-8
        return Keys.hmacShaKeyFor(keyBytes); // Dùng thuật toán HMAC-SHA để tạo ra khóa ký hoàn chỉnh.
    }

    // Sinh Access Token từ đối tượng Authentication (dùng khi đăng nhập Self-IDP)
    public String generateAccessToken(Authentication authentication) {
        String username = authentication.getName(); //Lấy tên đăng nhập từ đối tượng authentication vừa xác thực thành công.
        // Lấy danh sách quyền (Roles + Permissions) của user và nối thành chuỗi phân tách bằng dấu phẩy , ví dụ: "ROLE_USER,USER_READ"
        String authorities = authentication.getAuthorities().stream() 
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(","));

        Map<String, Object> claims = new HashMap<>(); //tạo một Map để chứa các thông tin phụ (claims) đính kèm vào payload của JWT
        claims.put("authorities", authorities); // ở đây bạn nhét danh sách quyền vào claim có tên "authorities" 
        // //                                      để khi giải mã token, hệ thống biết user này có những quyền gì.
        Date now = new Date(); // Thời điểm hiện tại
        Date expiryDate = new Date(now.getTime() + jwtExpirationInMs); // Thời điểm hết hạn

        //Khởi tạo trình tạo chuỗi JWT của thư viện JJWT
        return Jwts.builder()
                .subject(username) // Chủ sở hữu token vào trường subject (thường là username)
                .claims(claims) //Nhét toàn bộ dữ liệu phụ (authorities) vào phần ruột của token.
                .issuedAt(now) // Thời gian phát hành
                .expiration(expiryDate) // Thời gian hết hạn
                .signWith(getSigningKey()) //Dùng khóa bí mật SecretKey ký tên lên token để chống sửa đổi nội dung.
                .compact(); //  Nén tất cả lại và xuất ra chuỗi JWT hoàn chỉnh có dạng xxxxx.yyyyy.zzzzz
    }

    // Sinh Access Token trực tiếp từ username và chuỗi authorities (dùng sau khi xác thực 2FA OTP)
    public String generateAccessToken(String username, String authorities) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("authorities", authorities);

        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + jwtExpirationInMs);

        return Jwts.builder()
                .subject(username)
                .claims(claims)
                .issuedAt(now)
                .expiration(expiryDate)
                .signWith(getSigningKey())
                .compact();
    }

    // Sinh Refresh Token (thời hạn dài 7 ngày, chỉ chứa subject là username)
    //Điểm khác biệt là Refresh Token không chứa danh sách quyền (claims), nó chỉ chứa mỗi username
    //vì mục đích duy nhất của nó là dùng để đổi lấy Access Token mới chứ không dùng để gọi các API nghiệp vụ.
    public String generateRefreshToken(String username) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + refreshExpirationInMs);

        return Jwts.builder()
                .subject(username)
                .issuedAt(now)
                .expiration(expiryDate)
                .signWith(getSigningKey())
                .compact();
    }

    // lấy tên đăng nhập từ token
    public String getUsernameFromToken(String token) {
        return getClaimFromToken(token, Claims::getSubject);
        // tức là sau khi giải mã token, • 
	    // gọi hàm getSubject() để lấy đúng trường sub (nơi lưu username lúc tạo token) trả về cho tôi".
    }

    //Gọi hàm tổng quát ở trên và truyền Claims::getExpiration để lấy ra ngày giờ hết hạn của token.
    public Date getExpirationDateFromToken(String token) {
        return getClaimFromToken(token, Claims::getExpiration);
    }

    //Một hàm tổng quát nhận vào chuỗi token và một hàm trích xuất (claimsResolver)
	//đầu vào của hướng dẫn là đối tượng Claims và đầu ra là kiểu T.
    public <T> T getClaimFromToken(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = getAllClaimsFromToken(token); //lấy toàn bộ ruột token, sau đó áp dụng hàm trích xuất 
                                                            //để lấy đúng 1 trường dữ liệu mong muốn.
        return claimsResolver.apply(claims);
    }

    // Giải mã toàn bộ payload (Claims) của JWT bằng SecretKey
    public Claims getAllClaimsFromToken(String token) {
        return Jwts.parser()  //Gọi bộ phân tích JWT.
                .verifyWith(getSigningKey()) //  Đưa khóa bí mật vào để kiểm tra chữ ký của token.
                                             //  Nếu token bị ai đó sửa dù chỉ 1 ký tự, hàm này sẽ ném lỗi ngay lập tức.
                .build()
                .parseSignedClaims(token)  //Đưa chuỗi token thô vào để máy bắt đầu giải mã Base64, xác minh chữ ký và tách các phần của token ra.
                .getPayload(); // Trả về toàn bộ phần ruột (Claims - chứa sub, authorities, iat, exp)
                               // dưới dạng một đối tượng Claims (giống như một cái Map)
    }

    // Kiểm tra token có hợp lệ (đúng chữ ký, đúng định dạng và chưa hết hạn) hay không
    public boolean validateToken(String token) {
        try {
            //• chỉ cần chạy lệnh phân tích để thư viện JJWT 
            //verifyWith(getSigningKey() :Khi tạo token lúc đăng nhập, server đã dùng SecretKey này để "ký tên" vào đuôi token.
            // Bây giờ server dùng lại chính SecretKey đó để kiểm tra xem token gửi lên có bị hacker sửa đổi nội dung hay làm giả hay không.
            //parseSignedClaims(token) : Đưa chuỗi token --> vào để tiến hành kiểm tra và bóc tách dữ liệu.
            Jwts.parser().verifyWith(getSigningKey()).build().parseSignedClaims(token);
            return true; // xác nhận token đã Hợp lệ
        } catch (Exception ex) {
            log.warn("JWT validation failed: {}", ex.getMessage()); // Ghi log lý do token lỗi/hết hạn
        }
        return false; // Không hợp lệ
    }

    // Lấy thời gian sống Access Token (ms)
    public long getJwtExpirationInMs() {
        return jwtExpirationInMs;
    }
}
