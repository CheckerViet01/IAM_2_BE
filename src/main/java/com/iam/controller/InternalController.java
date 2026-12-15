package com.iam.controller;

import com.iam.dto.response.ApiResponse;
import com.iam.entity.Permission;
import com.iam.entity.Role;
import com.iam.entity.User;
import com.iam.exception.AppException;
import com.iam.exception.ErrorCode;
import com.iam.repository.RoleRepository;
import com.iam.repository.UserRepository;
import com.iam.service.RedisSecurityService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.Collectors;

/**
 * API nội bộ (/internal/**) dành cho:
 * 1. Giao tiếp Service-to-Service (chỉ chấp nhận token của service account / client_credentials).
 * 2. Nhận Webhook đồng bộ sự kiện từ Keycloak Event Listener SPI (kèm xác thực HMAC-SHA256 & idempotent).
 */
@RestController
@RequestMapping("/internal")
@RequiredArgsConstructor
@Slf4j
@Tag(name = "Internal Service APIs", description = "API nội bộ cho Service-to-Service & Keycloak Event Listener Webhook")
public class InternalController {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final JdbcTemplate jdbcTemplate;
    private final RedisSecurityService redisSecurityService;

    @Value("${app.keycloak.webhook-secret:iam-keycloak-webhook-secret-2026}")
    private String webhookSecret;

    @GetMapping("/users/{username}")
    @Operation(summary = "Lấy thông tin user nội bộ cho Service khác (chỉ chấp nhận Client Credentials token)")
    public ApiResponse<Map<String, Object>> getInternalUser(
            @PathVariable String username,
            Authentication authentication) {

        if (authentication == null || !isServiceAccountToken(authentication)) {
            throw new AppException(ErrorCode.UNAUTHORIZED,
                    "API nội bộ chỉ chấp nhận token của Service Account (Client Credentials), từ chối token người dùng!");
        }

        User user = userRepository.findByUsername(username)
                .or(() -> userRepository.findByEmail(username))
                .or(() -> userRepository.findByKeycloakId(username))
                .orElseThrow(() -> new AppException(ErrorCode.USER_NOT_FOUND));

        Map<String, Object> data = new HashMap<>();
        data.put("id", user.getId());
        data.put("username", user.getUsername());
        data.put("email", user.getEmail());
        data.put("fullName", user.getFullName());
        data.put("locked", user.isLocked());
        data.put("enabled", user.isEnabled());
        data.put("roles", user.getRoles().stream().map(Role::getCode).collect(Collectors.toSet()));
        data.put("permissions", user.getRoles().stream()
                .flatMap(r -> r.getPermissions().stream().map(Permission::getCode))
                .collect(Collectors.toSet()));
        return ApiResponse.ok(data);
    }

    @PostMapping("/keycloak-events")
    @Transactional
    @Operation(summary = "Webhook nhận sự kiện từ Keycloak Event Listener SPI")
    public ApiResponse<String> handleKeycloakEvent(
            @RequestHeader(value = "X-Keycloak-Signature", required = false) String signature,
            @RequestBody String rawBody) {

        if (!verifyHmac(rawBody, signature)) {
            throw new AppException(ErrorCode.UNAUTHORIZED, "Chữ ký HMAC Webhook không hợp lệ!");
        }

        try {
            com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
            @SuppressWarnings("unchecked")
            Map<String, Object> payload = mapper.readValue(rawBody, Map.class);

            String eventId = String.valueOf(payload.getOrDefault("eventId", UUID.randomUUID().toString()));
            String eventType = String.valueOf(payload.getOrDefault("eventType", "UNKNOWN"));
            String keycloakUserId = payload.get("userId") != null ? payload.get("userId").toString() : null;
            String username = payload.get("username") != null ? payload.get("username").toString() : null;
            String email = payload.get("email") != null ? payload.get("email").toString() : null;

            // 1. Kiểm tra idempotent: tránh xử lý trùng lặp cùng 1 eventId
            Integer exists = jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM keycloak_processed_events WHERE event_id = ?",
                    Integer.class, eventId);
            if (exists != null && exists > 0) {
                log.info("Ignored duplicate Keycloak eventId={}", eventId);
                return ApiResponse.ok("Duplicate event ignored", "DUPLICATE");
            }

            // 2. Xử lý đồng bộ theo loại sự kiện
            switch (eventType) {
                case "REGISTER", "ADMIN_CREATE_USER" -> syncCreateOrUpdateUser(keycloakUserId, username, email);
                case "UPDATE_PROFILE", "ADMIN_UPDATE_USER" -> syncCreateOrUpdateUser(keycloakUserId, username, email);
                case "ADMIN_DELETE_USER" -> {
                    if (keycloakUserId != null) {
                        userRepository.findByKeycloakId(keycloakUserId).ifPresent(u -> {
                            userRepository.delete(u);
                            redisSecurityService.revokeUserTokensBeforeNow(u.getUsername());
                        });
                    }
                }
                case "LOGIN", "LOGIN_ERROR", "LOGOUT", "UPDATE_PASSWORD" -> {
                    if ("LOGOUT".equals(eventType) && username != null) {
                        redisSecurityService.revokeUserTokensBeforeNow(username);
                    }
                    logUserActivity(username, eventType, payload.toString());
                }
                default -> log.debug("Unhandled Keycloak eventType={}", eventType);
            }

            // 3. Ghi nhận event đã xử lý
            jdbcTemplate.update(
                    "INSERT INTO keycloak_processed_events (event_id, event_type, processed_at) VALUES (?, ?, CURRENT_TIMESTAMP)",
                    eventId, eventType);

            return ApiResponse.ok("Event processed", "OK");
        } catch (AppException ae) {
            throw ae;
        } catch (Exception ex) {
            log.error("Error processing Keycloak event webhook: {}", ex.getMessage(), ex);
            throw new AppException(ErrorCode.INTERNAL_SERVER_ERROR, "Lỗi xử lý webhook: " + ex.getMessage());
        }
    }

    private void syncCreateOrUpdateUser(String keycloakId, String username, String email) {
        String effectiveUser = (username != null && !username.isBlank()) ? username : email;
        if (effectiveUser == null || effectiveUser.isBlank()) return;

        Optional<User> existing = (keycloakId != null ? userRepository.findByKeycloakId(keycloakId) : Optional.<User>empty())
                .or(() -> userRepository.findByUsername(effectiveUser))
                .or(() -> email != null ? userRepository.findByEmail(email) : Optional.<User>empty());

        if (existing.isPresent()) {
            User u = existing.get();
            if (keycloakId != null) u.setKeycloakId(keycloakId);
            if (email != null && !email.isBlank()) u.setEmail(email);
            userRepository.save(u);
        } else {
            Set<Role> roles = new HashSet<>();
            roleRepository.findByCode("USER").ifPresent(roles::add);
            User u = User.builder()
                    .username(effectiveUser)
                    .email(email != null ? email : effectiveUser)
                    .keycloakId(keycloakId)
                    .authProvider("KEYCLOAK")
                    .enabled(true)
                    .locked(false)
                    .roles(roles)
                    .build();
            userRepository.save(u);
        }
    }

    private void logUserActivity(String username, String action, String details) {
        try {
            jdbcTemplate.update(
                    "INSERT INTO user_activity_logs (username, action, status, details, created_at) VALUES (?, ?, 'SUCCESS', ?, CURRENT_TIMESTAMP)",
                    username != null ? username : "UNKNOWN", action, details.length() > 400 ? details.substring(0, 400) : details);
        } catch (Exception ex) {
            log.debug("Skip activity log insert: {}", ex.getMessage());
        }
    }

    private boolean isServiceAccountToken(Authentication auth) {
        if (auth.getPrincipal() instanceof Jwt jwt) {
            String azp = jwt.getClaimAsString("azp");
            String preferredUsername = jwt.getClaimAsString("preferred_username");
            String clientId = jwt.getClaimAsString("client_id");
            String grantType = jwt.getClaimAsString("grant_type");
            return "client_credentials".equals(grantType)
                    || (preferredUsername != null && preferredUsername.startsWith("service-account-"))
                    || (clientId != null && !clientId.isBlank())
                    || ("storage-service".equals(azp) || "iam-admin-client".equals(azp));
        }
        return auth.getAuthorities().stream()
                .anyMatch(a -> "ROLE_SERVICE".equalsIgnoreCase(a.getAuthority()));
    }

    private boolean verifyHmac(String payload, String signature) {
        if (signature == null || signature.isBlank()) return false;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(webhookSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] rawHmac = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            String expected = HexFormat.of().formatHex(rawHmac);
            return expected.equalsIgnoreCase(signature.trim());
        } catch (Exception e) {
            return false;
        }
    }
}
