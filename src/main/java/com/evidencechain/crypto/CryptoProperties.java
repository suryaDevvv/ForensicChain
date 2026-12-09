package com.evidencechain.crypto;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "evidencechain.crypto")
public record CryptoProperties(String encryptionKeyBase64) {
}
