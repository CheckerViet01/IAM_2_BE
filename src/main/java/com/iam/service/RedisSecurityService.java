package com.iam.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;

/**
 * Quản lý Token Blacklist, Thu hồi phiên (revoked_before), và Brute Force Counter trên Redis.
 * Tự động fallback an toàn (không làm sập app) nếu Redis tạm thời chưa kết nối ở môi trường dev.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class RedisSecurityService {

    private final StringRedisTemplate redisTemplate;

    private static final String BLACKLIST_PREFIX = "iam:blacklist:";
    private static final String REVOKED_BEFORE_PREFIX = "iam:revoked_before:";
    private static final String BRUTE_FORCE_PREFIX = "iam:login_fail:";

    public void blacklistToken(String token, long ttlSeconds) {
        if (token == null || token.isBlank() || ttlSeconds <= 0) return;
        try {
            String key = BLACKLIST_PREFIX + sha256(token);
            redisTemplate.opsForValue().set(key, "1", Duration.ofSeconds(ttlSeconds));
        } catch (Exception ex) {
            log.warn("Redis unavailable for blacklistToken: {}", ex.getMessage());
        }
    }

    public boolean isTokenBlacklisted(String token) {
        if (token == null || token.isBlank()) return false;
        try {
            return Boolean.TRUE.equals(redisTemplate.hasKey(BLACKLIST_PREFIX + sha256(token)));
        } catch (Exception ex) {
            return false;
        }
    }

    public void revokeUserTokensBeforeNow(String userIdentifier) {
        if (userIdentifier == null || userIdentifier.isBlank()) return;
        try {
            String epochSec = String.valueOf(Instant.now().getEpochSecond());
            redisTemplate.opsForValue().set(REVOKED_BEFORE_PREFIX + userIdentifier, epochSec, Duration.ofDays(7));
        } catch (Exception ex) {
            log.warn("Redis unavailable for revokeUserTokensBeforeNow: {}", ex.getMessage());
        }
    }

    public long recordFailedLogin(String username) {
        if (username == null || username.isBlank()) return 0;
        try {
            String key = BRUTE_FORCE_PREFIX + username.toLowerCase();
            Long count = redisTemplate.opsForValue().increment(key);
            if (count != null && count == 1L) {
                redisTemplate.expire(key, Duration.ofMinutes(15));
            }
            return count != null ? count : 0;
        } catch (Exception ex) {
            return 0;
        }
    }

    public boolean isBruteForceLocked(String username) {
        if (username == null || username.isBlank()) return false;
        try {
            String val = redisTemplate.opsForValue().get(BRUTE_FORCE_PREFIX + username.toLowerCase());
            return val != null && Long.parseLong(val) >= 5;
        } catch (Exception ex) {
            return false;
        }
    }

    public void resetFailedLogin(String username) {
        if (username == null || username.isBlank()) return;
        try {
            redisTemplate.delete(BRUTE_FORCE_PREFIX + username.toLowerCase());
        } catch (Exception ignored) {}
    }

    private String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception e) {
            return String.valueOf(input.hashCode());
        }
    }
}
