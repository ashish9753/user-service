package com.ashishdev.userservice.config.security;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

@Component
public class JwtSecurity {
    private static final long TOKEN_LIFETIME_SECONDS = 86_400;
    private final byte[] secret;
    private final ObjectMapper objectMapper;

    public JwtSecurity(@Value("${JWT_SECRET:local-development-secret-change-this-before-deploying}") String secret, ObjectMapper objectMapper) {
        this.secret = secret.getBytes(StandardCharsets.UTF_8);
        if (this.secret.length < 32) {
            throw new IllegalArgumentException("JWT_SECRET must contain at least 32 bytes");
        }
        this.objectMapper = objectMapper;
    }

    public String createToken(Long userId, String email, String role) {
        if (userId == null || email == null || email.isBlank()) {
            throw new IllegalArgumentException("userId and email are required to create a token");
        }
        String resolvedRole = (role == null || role.isBlank()) ? "USER" : role;
        try {
            Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
            String header = encoder.encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
            long now = Instant.now().getEpochSecond();
            String payloadJson = objectMapper.writeValueAsString(Map.of(
                    "sub", userId.toString(), "email", email, "role", resolvedRole,
                    "iat", now, "exp", now + TOKEN_LIFETIME_SECONDS));
            String payload = encoder.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
            String unsigned = header + "." + payload;
            return unsigned + "." + encoder.encodeToString(sign(unsigned));
        } catch (Exception ex) {
            throw new IllegalStateException("Could not create authentication token", ex);
        }
    }

    public Map<String, Object> verifyAndRead(String token) {
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
                return null;
            }
            Map<String, Object> header = objectMapper.readValue(Base64.getUrlDecoder().decode(parts[0]), new TypeReference<>() {});
            if (!"HS256".equals(header.get("alg"))) {
                return null;
            }
            if (!MessageDigestSupport.constantTimeEquals(sign(parts[0] + "." + parts[1]), Base64.getUrlDecoder().decode(parts[2]))) {
                return null;
            }
            Map<String, Object> claims = objectMapper.readValue(Base64.getUrlDecoder().decode(parts[1]), new TypeReference<>() {});
            Object expiration = claims.get("exp");
            if (claims.get("sub") == null || !(expiration instanceof Number) || ((Number) expiration).longValue() <= Instant.now().getEpochSecond()) return null;
            return claims;
        } catch (Exception ex) {
            return null;
        }
    }

    private byte[] sign(String value) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret, "HmacSHA256"));
        return mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
    }

    public long getTokenLifetimeSeconds() { return TOKEN_LIFETIME_SECONDS; }

    private static final class MessageDigestSupport {
        private static boolean constantTimeEquals(byte[] left, byte[] right) {
            return java.security.MessageDigest.isEqual(left, right);
        }
    }
}
