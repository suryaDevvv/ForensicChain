package com.evidencechain.crypto;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CryptoConfigurationTest {

    private final CryptoConfiguration configuration = new CryptoConfiguration();

    @Test
    void rejectsMissingEncryptionKey() {
        assertThatThrownBy(() -> configuration.evidenceEncryptionKey(new CryptoProperties("")))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must be set");
    }

    @Test
    void rejectsInvalidBase64EncryptionKey() {
        assertThatThrownBy(() -> configuration.evidenceEncryptionKey(new CryptoProperties("invalid!base64")))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("valid Base64");
    }

    @Test
    void rejectsEncryptionKeyNotEqualTo32Bytes() {
        String shortKey = Base64.getEncoder().encodeToString(new byte[16]);

        assertThatThrownBy(() -> configuration.evidenceEncryptionKey(new CryptoProperties(shortKey)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("32 bytes");
    }

    @Test
    void accepts32ByteAes256Key() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);

        var key = configuration.evidenceEncryptionKey(
                new CryptoProperties(Base64.getEncoder().encodeToString(bytes)));

        assertThat(key.secretKey().getAlgorithm()).isEqualTo("AES");
        assertThat(key.secretKey().getEncoded()).hasSize(32);
    }
}
