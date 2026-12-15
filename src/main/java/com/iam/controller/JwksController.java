package com.iam.controller;

import com.iam.security.RsaKeyProvider;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequiredArgsConstructor
@Tag(name = "JWKS Public Key", description = "Endpoint cung cấp Public Key RSA (RS256) cho Gateway và Resource Server")
public class JwksController {

    private final RsaKeyProvider rsaKeyProvider;

    @GetMapping({"/.well-known/jwks.json", "/api/v1/auth/.well-known/jwks.json"})
    @Operation(summary = "Lấy danh sách Public Key chuẩn JWK Set (RS256)")
    public Map<String, Object> getJwks() {
        return rsaKeyProvider.getJwkSet();
    }
}
