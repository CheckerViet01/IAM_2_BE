package com.iam.service; // Khai báo package chứa các lớp nghiệp vụ (Service)

import com.iam.dto.response.TokenResponse; // DTO chứa accessToken và refreshToken
import org.springframework.stereotype.Component; // Đánh dấu là một Spring Bean

import java.time.LocalDateTime; // Kiểu ngày giờ
import java.util.Map; // Interface Map
import java.util.concurrent.ConcurrentHashMap; // Map an toàn đa luồng khi nhiều người đăng nhập cùng lúc

/**
 * Quản lý phiên token tạm thời khi đăng nhập yêu cầu xác thực 2 bước (2FA).
 * Sau khi người dùng xác thực OTP thành công, token chính chủ (Keycloak/Self)
 * sẽ được trả về nguyên vẹn để người dùng đăng nhập vào hệ thống ngay lập tức.
 */
@Component // Đăng ký Bean vào Spring Container , giúp dữ liệu lưu trên RAM được giữ xuyên suốt giữa các request khác nhau của người dùng.
public class TwoFactorSessionManager {

    private static class SessionEntry { // Lớp nội bộ lưu cặp TokenResponse kèm thời gian hết hạn
        final TokenResponse tokenResponse; // Bộ token thật (accessToken + refreshToken)
        final LocalDateTime expiresAt; // Thời điểm phiên tạm hết hạn

        SessionEntry(TokenResponse tokenResponse, LocalDateTime expiresAt) { // Constructor khởi tạo SessionEntry
            this.tokenResponse = tokenResponse; // Gán tokenResponse
            this.expiresAt = expiresAt; // Gán thời điểm hết hạn
        }
    }
  // tạo 1 cái map nằm trực tiếp trên bộ nhớ ram của server để lưu cặp khóa ( String ) --> gói token (  SessionEntry)
    private final Map<String, SessionEntry> sessionStore = new ConcurrentHashMap<>(); 
    // Kho lưu tạm trên RAM theo key ( chìa khóa) "2FA_LOGIN:<userId>:<otp>"

    public void storeSession(String tokenKey, TokenResponse tokenResponse, int expiryMinutes) { // Lưu token tạm khi bước 1 Login thành công nhưng cần chờ OTP
        if (tokenKey != null && tokenResponse != null) { // Kiểm tra key và token hợp lệ
            sessionStore.put(tokenKey, new SessionEntry(tokenResponse, LocalDateTime.now().plusMinutes(expiryMinutes))); // Cất vào Map với hạn expiryMinutes phút
        }
    }

    public TokenResponse retrieveAndRemove(String tokenKey) { // Lấy lại token thật và xóa ngay khỏi bộ nhớ khi nhập đúng OTP
        if (tokenKey == null) return null; // Nếu key rỗng thì trả null
        SessionEntry entry = sessionStore.remove(tokenKey); // Lấy ra gói SessionEntry và vừa xóa vĩnh viễn nó khỏi sessionStore 
        if (entry != null && entry.expiresAt.isAfter(LocalDateTime.now())) { // Nếu tìm thấy và chưa quá hạn
            return entry.tokenResponse; // Trả về bộ token thật để cấp cho Client
        }
        return null; // Hết hạn hoặc không tồn tại thì trả null
    }
}
