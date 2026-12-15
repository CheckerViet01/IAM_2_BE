package com.iam.filter; // Package chứa các bộ lọc (Filter) đón đầu HTTP Request

import jakarta.servlet.FilterChain; // Chuỗi các filter tiếp theo
import jakarta.servlet.ServletException; // Ngoại lệ Servlet
import jakarta.servlet.http.HttpServletRequest; // Đối tượng HTTP Request
import jakarta.servlet.http.HttpServletResponse; // Đối tượng HTTP Response
import lombok.extern.slf4j.Slf4j; // Kích hoạt logger SLF4J
import org.springframework.core.Ordered; // Giao diện quy định thứ tự chạy Filter
import org.springframework.core.annotation.Order; // Annotation đặt thứ tự ưu tiên
import org.springframework.stereotype.Component; // Đăng ký là Spring Bean
import org.springframework.web.filter.OncePerRequestFilter; // Đảm bảo Filter chỉ chạy đúng 1 lần cho mỗi Request
import org.springframework.web.util.ContentCachingRequestWrapper; // Bọc Request để đọc được Body nhiều lần mà không mất stream
import org.springframework.web.util.ContentCachingResponseWrapper; // Bọc Response để đọc được Body trả về trước khi gửi cho Client

import java.io.IOException; // Ngoại lệ đọc/ghi I/O
import java.nio.charset.StandardCharsets; // Bộ mã ký tự UTF-8
import java.util.regex.Pattern; // Biểu thức chính quy Regex để tìm và che dữ liệu nhạy cảm

/**
 * Filter ghi log request, response theo yêu cầu đề bài mục 8:
 * - Ghi log request URL, Method, status code, thời gian xử lý
 * - Che giấu hoàn toàn các thông tin nhạy cảm (password, secret, token)
 */
@Component // Đăng ký Bean
@Order(Ordered.HIGHEST_PRECEDENCE) // Đặt độ ưu tiên cao nhất: chạy đầu tiên trước mọi Filter khác (kể cả Spring Security)
@Slf4j // Tạo biến log
public class RequestResponseLoggingFilter extends OncePerRequestFilter {

    // Regex tìm các trường nhạy cảm trong chuỗi JSON (không phân biệt hoa thường) để che đi
    private static final Pattern SENSITIVE_DATA_PATTERN = Pattern.compile(
            "\"(password|oldPassword|newPassword|clientSecret|client_secret|refreshToken|refresh_token)\"\\s*:\\s*\"[^\"]*\"",
            Pattern.CASE_INSENSITIVE
    );

    @Override // Hàm xử lý chính cho mỗi HTTP Request
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        // Không log các file tĩnh và swagger docs để tránh làm rác file log
        String uri = request.getRequestURI(); // Lấy đường dẫn URI được gọi
        if (uri.startsWith("/v3/api-docs") || uri.startsWith("/swagger-ui") || uri.endsWith(".css") || uri.endsWith(".js") || uri.endsWith(".ico")) {
            filterChain.doFilter(request, response); // Cho đi thẳng qua filter tiếp theo
            return; // Kết thúc hàm
        }

        long startTime = System.currentTimeMillis(); // Ghi lại mốc thời gian bắt đầu xử lý Request
        ContentCachingRequestWrapper requestWrapper = new ContentCachingRequestWrapper(request, 1024 * 1024); // Bọc Request (cache tối đa 1MB)
        ContentCachingResponseWrapper responseWrapper = new ContentCachingResponseWrapper(response); // Bọc Response để lát nữa đọc Body trả về

        try {
            filterChain.doFilter(requestWrapper, responseWrapper); // Chuyển tiếp Request/Response đã bọc vào các Filter sau và Controller
        } finally {
            long duration = System.currentTimeMillis() - startTime; // Tính tổng thời gian xử lý Request (ms)
            logRequestAndResponse(requestWrapper, responseWrapper, duration); // Ghi log thông tin Request & Response đã che mật khẩu
            responseWrapper.copyBodyToResponse(); // BẮT BUỘC: chép lại nội dung Response từ bộ nhớ đệm ra luồng trả về cho Client
        }
    }

    // Hàm tổng hợp thông tin và in ra log
    private void logRequestAndResponse(ContentCachingRequestWrapper request, ContentCachingResponseWrapper response, long duration) {
        String method = request.getMethod(); // Lấy HTTP Method (GET, POST, PUT, DELETE...)
        String uri = request.getRequestURI(); // Lấy URI
        String queryString = request.getQueryString() != null ? "?" + request.getQueryString() : ""; // Lấy tham số query (nếu có)
        int status = response.getStatus(); // Lấy mã HTTP Status trả về (200, 400, 401, 403, 500...)

        String requestBody = getPayload(request.getContentAsByteArray()); // Đọc nội dung Request Body dạng chuỗi
        String responseBody = getPayload(response.getContentAsByteArray()); // Đọc nội dung Response Body dạng chuỗi

        // Che giấu toàn bộ thông tin nhạy cảm (password, token...) trước khi ghi log
        String maskedRequestBody = maskSensitiveData(requestBody);
        String maskedResponseBody = maskSensitiveData(responseBody);

        // Ghi log chuẩn format (nếu Response quá 500 ký tự thì cắt bớt để log gọn)
        log.info("[HTTP] {} {}{} | Status={} | Duration={}ms | ReqBody={} | RespBody={}",
                method, uri, queryString, status, duration,
                maskedRequestBody.isBlank() ? "-" : maskedRequestBody,
                maskedResponseBody.isBlank() ? "-" : (maskedResponseBody.length() > 500 ? maskedResponseBody.substring(0, 500) + "...(truncated)" : maskedResponseBody)
        );
    }

    // Chuyển mảng byte thành chuỗi UTF-8 trên 1 dòng
    private String getPayload(byte[] content) {
        if (content == null || content.length == 0) { // Nếu không có body
            return ""; // Trả về chuỗi rỗng
        }
        return new String(content, StandardCharsets.UTF_8).replaceAll("[\\r\\n]+", " ").trim(); // Xóa xuống dòng cho gọn log
    }

    // Thay thế giá trị các trường nhạy cảm bằng "***MASKED***"
    private String maskSensitiveData(String content) {
        if (content == null || content.isBlank()) { // Nếu chuỗi rỗng
            return "";
        }
        return SENSITIVE_DATA_PATTERN.matcher(content).replaceAll("\"$1\":\"***MASKED***\""); // Giữ nguyên tên trường ($1), che giá trị
    }
}
