package com.iam.security;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Quản lý cặp khóa RSA-2048 để ký JWT bằng thuật toán RS256 (chế độ Self-IDP)
 * và xuất Public Key qua endpoint /.well-known/jwks.json cho các Resource Server khác.
 */
@Component
@Getter
@Slf4j
public class RsaKeyProvider {

    private RSAPublicKey publicKey;
    private RSAPrivateKey privateKey;
    private String keyId;

    @PostConstruct
    public void init() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair keyPair = generator.generateKeyPair();
            this.publicKey = (RSAPublicKey) keyPair.getPublic();
            this.privateKey = (RSAPrivateKey) keyPair.getPrivate();
            this.keyId = UUID.randomUUID().toString();
            log.info("Initialized RSA-2048 key pair for Self-IDP RS256 signing, kid={}", keyId);
        } catch (Exception e) {
            throw new IllegalStateException("Không thể khởi tạo cặp khóa RSA-2048", e);
        }
    }

    public Map<String, Object> getJwkSet() {
        String n = base64UrlEncode(publicKey.getModulus());
        String e = base64UrlEncode(publicKey.getPublicExponent());
        Map<String, Object> jwk = Map.of(
                "kty", "RSA",
                "use", "sig",
                "alg", "RS256",
                "kid", keyId,
                "n", n,
                "e", e
        );
        return Map.of("keys", List.of(jwk));
    }

    private String base64UrlEncode(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            byte[] tmp = new byte[bytes.length - 1];
            System.arraycopy(bytes, 1, tmp, 0, tmp.length);
            bytes = tmp;
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
