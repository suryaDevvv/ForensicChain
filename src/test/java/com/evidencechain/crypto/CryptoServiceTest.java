package com.evidencechain.crypto;

import com.evidencechain.common.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CryptoServiceTest {

    private CryptoService cryptoService;

    @BeforeEach
    void setUp() {
        byte[] keyBytes = new byte[32];
        new SecureRandom().nextBytes(keyBytes);
        cryptoService = new CryptoService(
                new CryptoConfiguration.EvidenceEncryptionKey(new SecretKeySpec(keyBytes, "AES")));
    }

    @Test
    void computesExpectedSha256HexDigest() {
        String hash = cryptoService.sha256Hex("abc".getBytes(StandardCharsets.UTF_8));
        assertThat(hash).isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void encryptsAndDecryptsRoundTripWithUniqueIvs() {
        UUID evidenceId = UUID.randomUUID();
        byte[] plaintext = "Synthetic digital forensic artifact".getBytes(StandardCharsets.UTF_8);
        String sha256 = cryptoService.sha256Hex(plaintext);

        CryptoService.EncryptedPayload first = cryptoService.encrypt(plaintext, evidenceId, sha256);
        CryptoService.EncryptedPayload second = cryptoService.encrypt(plaintext, evidenceId, sha256);

        assertThat(first.iv()).hasSize(12);
        assertThat(first.iv()).isNotEqualTo(second.iv());
        assertThat(first.ciphertext()).isNotEqualTo(plaintext);
        assertThat(cryptoService.decrypt(first.iv(), first.ciphertext(), evidenceId, sha256))
                .isEqualTo(plaintext);
    }

    @Test
    void detectsCiphertextOrAssociatedDataTamperingOnDecrypt() {
        UUID evidenceId = UUID.randomUUID();
        byte[] plaintext = "Tamper-evident bytes".getBytes(StandardCharsets.UTF_8);
        String sha256 = cryptoService.sha256Hex(plaintext);
        CryptoService.EncryptedPayload payload = cryptoService.encrypt(plaintext, evidenceId, sha256);

        byte[] tamperedCiphertext = payload.ciphertext().clone();
        tamperedCiphertext[0] ^= 0x01;

        assertThatThrownBy(() -> cryptoService.decrypt(payload.iv(), tamperedCiphertext, evidenceId, sha256))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> {
                    ApiException apiException = (ApiException) ex;
                    assertThat(apiException.getStatus()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(apiException.getCode()).isEqualTo("EVIDENCE_TAMPERED");
                });

        assertThatThrownBy(() -> cryptoService.decrypt(
                payload.iv(), payload.ciphertext(), UUID.randomUUID(), sha256))
                .isInstanceOf(ApiException.class);
    }

    @Test
    void computesDeterministicCustodyHashesAcrossMicrosecondTruncation() {
        UUID evidenceId = UUID.randomUUID();
        UUID actorId = UUID.randomUUID();
        Instant fullPrecision = Instant.parse("2026-12-09T18:15:30.123456789Z");
        Instant dbPrecision = CryptoService.normalizeTimestamp(fullPrecision);

        String hashFull = cryptoService.computeCustodyHash(new CryptoService.CustodyHashInput(
                evidenceId, 1, "INGESTED", actorId, "investigator", "note",
                "a".repeat(64), CryptoService.GENESIS_PREVIOUS_HASH, fullPrecision));
        String hashDb = cryptoService.computeCustodyHash(new CryptoService.CustodyHashInput(
                evidenceId, 1, "INGESTED", actorId, "investigator", "note",
                "a".repeat(64), CryptoService.GENESIS_PREVIOUS_HASH, dbPrecision));
        String hashModifiedNotes = cryptoService.computeCustodyHash(new CryptoService.CustodyHashInput(
                evidenceId, 1, "INGESTED", actorId, "investigator", "tampered",
                "a".repeat(64), CryptoService.GENESIS_PREVIOUS_HASH, dbPrecision));

        assertThat(hashFull).isEqualTo(hashDb);
        assertThat(hashModifiedNotes).isNotEqualTo(hashDb);
    }
}
