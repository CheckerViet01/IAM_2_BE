package com.iam.controller;

import com.iam.dto.response.TokenResponse;
import com.iam.exception.AppException;
import com.iam.exception.ErrorCode;
import com.iam.security.JwtTokenProvider;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Endpoint cấp token Client Credentials cho giao tiếp Service-to-Service khi tắt Keycloak (Self-IDP).
 */
@RestController
@RequestMapping({"/api/auth/oauth", "/api/v1/auth/oauth"})
@RequiredArgsConstructor
@Tag(name = "Self-IDP OAuth2 Token", description = "Cấp token Client Credentials cho Service-to-Service ở chế độ Self-IDP")
public class OAuthClientTokenController {

    private final JwtTokenProvider jwtTokenProvider;
    private final PasswordEncoder passwordEncoder;

    // Danh sách client nội bộ mặc định cho Self-IDP
    private static final Map<String, String> INTERNAL_CLIENTS = Map.of(
            "storage-service", "storage-service-secret-2026",
            "api-gateway", "api-gateway-secret-2026"
    );

    @PostMapping(value = "/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    @Operation(summary = "Cấp Access Token theo luồng Client Credentials (Self-IDP)")
    public TokenResponse issueClientToken(@RequestParam Map<String, String> formParams) {
        String grantType = formParams.get("grant_type");
        String clientId = formParams.get("client_id");
        String clientSecret = formParams.get("client_secret");

        if (!"client_credentials".equals(grantType)) {
            throw new AppException(ErrorCode.INVALID_REQUEST, "Chỉ hỗ trợ grant_type=client_credentials");
        }
        String expectedSecret = INTERNAL_CLIENTS.get(clientId);
        if (expectedSecret == null || !expectedSecret.equals(clientSecret)) {
            throw new AppException(ErrorCode.INVALID_CREDENTIALS, "Sai client_id hoặc client_secret");
        }

        String accessToken = jwtTokenProvider.generateAccessToken("service-account-" + clientId, "ROLE_SERVICE");
        return TokenResponse.builder()
                .accessToken(accessToken)
                .tokenType("Bearer")
                .expiresIn(jwtTokenProvider.getJwtExpirationInMs() / 1000)
                .build();
    }
}
