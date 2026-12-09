package com.evidencechain.crypto;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

@Configuration
public class CryptoConfiguration {

    @Bean
    EvidenceEncryptionKey evidenceEncryptionKey(CryptoProperties properties) {
        if (properties.encryptionKeyBase64() == null || properties.encryptionKeyBase64().isBlank()) {
            throw new IllegalStateException(
                    "EVIDENCE_ENCRYPTION_KEY_BASE64 must be set before the application can start");
        }

        final byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(properties.encryptionKeyBase64());
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException(
                    "EVIDENCE_ENCRYPTION_KEY_BASE64 must contain valid Base64 data", exception);
        }

        if (decoded.length != 32) {
            throw new IllegalStateException(
                    "EVIDENCE_ENCRYPTION_KEY_BASE64 must decode to exactly 32 bytes for AES-256");
        }

        return new EvidenceEncryptionKey(new SecretKeySpec(decoded, "AES"));
    }

    public record EvidenceEncryptionKey(SecretKey secretKey) {
    }
}
