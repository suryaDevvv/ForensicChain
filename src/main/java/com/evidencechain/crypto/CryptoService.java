package com.evidencechain.crypto;

import com.evidencechain.common.ApiException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.UUID;

@Service
public class CryptoService {

    public static final String GENESIS_PREVIOUS_HASH = "0".repeat(64);
    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;

    private final CryptoConfiguration.EvidenceEncryptionKey encryptionKey;
    private final SecureRandom secureRandom = new SecureRandom();

    public CryptoService(CryptoConfiguration.EvidenceEncryptionKey encryptionKey) {
        this.encryptionKey = encryptionKey;
    }

    public String sha256Hex(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(data));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 algorithm is unavailable", exception);
        }
    }

    public EncryptedPayload encrypt(byte[] plaintext, UUID evidenceId, String sha256Hash) {
        byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
        secureRandom.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, encryptionKey.secretKey(),
                    new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            cipher.updateAAD(associatedData(evidenceId, sha256Hash));
            byte[] ciphertext = cipher.doFinal(plaintext);
            return new EncryptedPayload(iv, ciphertext);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Failed to encrypt evidence payload", exception);
        }
    }

    public byte[] decrypt(byte[] iv, byte[] ciphertext, UUID evidenceId, String sha256Hash) {
        if (iv == null || iv.length != GCM_IV_LENGTH_BYTES || ciphertext == null || ciphertext.length == 0) {
            throw new ApiException(HttpStatus.CONFLICT, "EVIDENCE_TAMPERED",
                    "Evidence integrity verification failed");
        }
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, encryptionKey.secretKey(),
                    new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            cipher.updateAAD(associatedData(evidenceId, sha256Hash));
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException exception) {
            throw new ApiException(HttpStatus.CONFLICT, "EVIDENCE_TAMPERED",
                    "Evidence integrity verification failed");
        }
    }

    public String computeCustodyHash(CustodyHashInput input) {
        StringBuilder canonical = new StringBuilder();
        appendField(canonical, input.evidenceId().toString());
        appendField(canonical, Integer.toString(input.sequenceNumber()));
        appendField(canonical, input.action());
        appendField(canonical, input.actorId().toString());
        appendField(canonical, input.actorUsername());
        appendField(canonical, input.notes() == null ? "" : input.notes());
        appendField(canonical, input.evidenceSha256());
        appendField(canonical, input.previousHash());
        appendField(canonical, formatTimestamp(input.occurredAt()));
        return sha256Hex(canonical.toString().getBytes(StandardCharsets.UTF_8));
    }

    public static Instant normalizeTimestamp(Instant timestamp) {
        return timestamp.truncatedTo(ChronoUnit.MICROS);
    }

    private static void appendField(StringBuilder builder, String value) {
        builder.append(value.length()).append(':').append(value).append('|');
    }

    private static String formatTimestamp(Instant timestamp) {
        Instant normalized = normalizeTimestamp(timestamp);
        long micros = normalized.getNano() / 1_000L;
        return normalized.getEpochSecond() + "." + String.format("%06d", micros);
    }

    private static byte[] associatedData(UUID evidenceId, String sha256Hash) {
        return (evidenceId + ":" + sha256Hash).getBytes(StandardCharsets.UTF_8);
    }

    public record EncryptedPayload(byte[] iv, byte[] ciphertext) {
    }

    public record CustodyHashInput(
            UUID evidenceId,
            int sequenceNumber,
            String action,
            UUID actorId,
            String actorUsername,
            String notes,
            String evidenceSha256,
            String previousHash,
            Instant occurredAt) {
    }
}
