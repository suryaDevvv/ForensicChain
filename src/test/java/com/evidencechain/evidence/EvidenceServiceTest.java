package com.evidencechain.evidence;

import com.evidencechain.auth.Role;
import com.evidencechain.auth.User;
import com.evidencechain.auth.UserRepository;
import com.evidencechain.cases.CaseRepository;
import com.evidencechain.cases.CaseStatus;
import com.evidencechain.cases.InvestigationCase;
import com.evidencechain.common.ApiException;
import com.evidencechain.crypto.CryptoConfiguration;
import com.evidencechain.crypto.CryptoService;
import com.evidencechain.custody.CustodyAction;
import com.evidencechain.custody.CustodyService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockMultipartFile;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class EvidenceServiceTest {

    private EvidenceRepository evidenceRepository;
    private EvidenceBlobRepository blobRepository;
    private CaseRepository caseRepository;
    private UserRepository userRepository;
    private CryptoService cryptoService;
    private CustodyService custodyService;
    private EvidenceService evidenceService;
    private User investigator;
    private InvestigationCase openCase;

    @BeforeEach
    void setUp() {
        evidenceRepository = mock(EvidenceRepository.class);
        blobRepository = mock(EvidenceBlobRepository.class);
        caseRepository = mock(CaseRepository.class);
        userRepository = mock(UserRepository.class);
        byte[] keyBytes = new byte[32];
        new SecureRandom().nextBytes(keyBytes);
        cryptoService = new CryptoService(
                new CryptoConfiguration.EvidenceEncryptionKey(new SecretKeySpec(keyBytes, "AES")));
        custodyService = mock(CustodyService.class);
        evidenceService = new EvidenceService(
                evidenceRepository, blobRepository, caseRepository, userRepository, cryptoService, custodyService);

        investigator = User.create("investigator", "bcrypt", Role.INVESTIGATOR);
        openCase = InvestigationCase.create("Case 1", "Synthetic case", investigator);
    }

    @Test
    void uploadEncryptsPayloadHashesBytesSanitizesFilenameAndRecordsGenesisEvent() {
        byte[] content = "Synthetic disk image chunk".getBytes(StandardCharsets.UTF_8);
        MockMultipartFile file = new MockMultipartFile(
                "file", "../../folder/disk-image.dd", "application/octet-stream", content);
        when(caseRepository.findById(openCase.getId())).thenReturn(Optional.of(openCase));
        when(userRepository.findByUsername("investigator")).thenReturn(Optional.of(investigator));
        when(evidenceRepository.save(any(Evidence.class))).thenAnswer(inv -> inv.getArgument(0));

        EvidenceResponse response = evidenceService.upload(
                openCase.getId(), file, "Disk image", "investigator");

        assertThat(response.filename()).isEqualTo("disk-image.dd");
        assertThat(response.sizeBytes()).isEqualTo(content.length);
        assertThat(response.sha256Hash()).isEqualTo(cryptoService.sha256Hex(content));
        assertThat(response.status()).isEqualTo(EvidenceStatus.ACTIVE);
        verify(blobRepository).save(any(EvidenceBlob.class));
        verify(custodyService).appendLockedEvent(
                any(Evidence.class), eq(investigator), eq(CustodyAction.INGESTED), any());
    }

    @Test
    void uploadRejectsEmptyFileAndClosedCase() {
        MockMultipartFile emptyFile = new MockMultipartFile("file", "empty.txt", "text/plain", new byte[0]);
        assertThatThrownBy(() -> evidenceService.upload(openCase.getId(), emptyFile, null, "investigator"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).getCode()).isEqualTo("EMPTY_FILE"));

        openCase.update("Case 1", "Closed", CaseStatus.CLOSED);
        MockMultipartFile validFile = new MockMultipartFile(
                "file", "log.txt", "text/plain", "log line".getBytes(StandardCharsets.UTF_8));
        when(caseRepository.findById(openCase.getId())).thenReturn(Optional.of(openCase));

        assertThatThrownBy(() -> evidenceService.upload(openCase.getId(), validFile, null, "investigator"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> {
                    ApiException apiException = (ApiException) ex;
                    assertThat(apiException.getStatus()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(apiException.getCode()).isEqualTo("CASE_CLOSED");
                });
        verify(evidenceRepository, never()).save(any());
    }

    @Test
    void downloadDecryptsVerifiesAndRecordsAccessedCustodyEvent() {
        byte[] content = "Forensic log payload".getBytes(StandardCharsets.UTF_8);
        UUID evidenceId = UUID.randomUUID();
        String hash = cryptoService.sha256Hex(content);
        Evidence evidence = Evidence.create(
                evidenceId, openCase, "log.txt", "text/plain", content.length, hash, "desc", investigator);
        CryptoService.EncryptedPayload encrypted = cryptoService.encrypt(content, evidenceId, hash);
        EvidenceBlob blob = new EvidenceBlob(evidenceId, encrypted.iv(), encrypted.ciphertext());

        when(evidenceRepository.findByIdForUpdate(evidenceId)).thenReturn(Optional.of(evidence));
        when(userRepository.findByUsername("auditor")).thenReturn(Optional.of(
                User.create("auditor", "hash", Role.AUDITOR)));
        when(blobRepository.findById(evidenceId)).thenReturn(Optional.of(blob));

        EvidenceDownload download = evidenceService.download(evidenceId, "auditor");

        assertThat(download.content()).isEqualTo(content);
        assertThat(download.sha256Hash()).isEqualTo(hash);
        verify(custodyService).appendLockedEvent(
                eq(evidence), any(User.class), eq(CustodyAction.ACCESSED), any());
    }

    @Test
    void downloadRejectsTamperedBlobWithoutLoggingAccess() {
        byte[] content = "Original".getBytes(StandardCharsets.UTF_8);
        UUID evidenceId = UUID.randomUUID();
        String hash = cryptoService.sha256Hex(content);
        Evidence evidence = Evidence.create(
                evidenceId, openCase, "log.txt", "text/plain", content.length, hash, null, investigator);
        CryptoService.EncryptedPayload encrypted = cryptoService.encrypt(content, evidenceId, hash);
        byte[] tamperedCiphertext = encrypted.ciphertext().clone();
        tamperedCiphertext[0] ^= 0x42;

        when(evidenceRepository.findByIdForUpdate(evidenceId)).thenReturn(Optional.of(evidence));
        when(userRepository.findByUsername("investigator")).thenReturn(Optional.of(investigator));
        when(blobRepository.findById(evidenceId))
                .thenReturn(Optional.of(new EvidenceBlob(evidenceId, encrypted.iv(), tamperedCiphertext)));

        assertThatThrownBy(() -> evidenceService.download(evidenceId, "investigator"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).getCode()).isEqualTo("EVIDENCE_TAMPERED"));
        verify(custodyService, never()).appendLockedEvent(any(), any(), any(), any());
    }

    @Test
    void archiveTransitionsActiveToArchivedAndRejectsSubsequentChanges() {
        UUID evidenceId = UUID.randomUUID();
        Evidence evidence = Evidence.create(
                evidenceId, openCase, "artifact.bin", "application/octet-stream", 4,
                "a".repeat(64), null, investigator);
        when(evidenceRepository.findByIdForUpdate(evidenceId)).thenReturn(Optional.of(evidence));
        when(userRepository.findByUsername("investigator")).thenReturn(Optional.of(investigator));
        when(evidenceRepository.save(any(Evidence.class))).thenAnswer(inv -> inv.getArgument(0));

        EvidenceResponse archived = evidenceService.updateStatus(
                evidenceId, new UpdateEvidenceStatusRequest(EvidenceStatus.ARCHIVED, "Retained"), "investigator");

        assertThat(archived.status()).isEqualTo(EvidenceStatus.ARCHIVED);
        verify(custodyService).appendLockedEvent(
                eq(evidence), eq(investigator), eq(CustodyAction.ARCHIVED), eq("Retained"));

        assertThatThrownBy(() -> evidenceService.updateStatus(
                evidenceId, new UpdateEvidenceStatusRequest(EvidenceStatus.ARCHIVED, "Again"), "investigator"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).getCode()).isEqualTo("EVIDENCE_ARCHIVED"));
    }

    @Test
    void verifyReportsValidAndTamperedStates() {
        byte[] content = "Verified evidence".getBytes(StandardCharsets.UTF_8);
        UUID evidenceId = UUID.randomUUID();
        String hash = cryptoService.sha256Hex(content);
        Evidence evidence = Evidence.create(
                evidenceId, openCase, "ev.txt", "text/plain", content.length, hash, null, investigator);
        CryptoService.EncryptedPayload encrypted = cryptoService.encrypt(content, evidenceId, hash);
        EvidenceBlob validBlob = new EvidenceBlob(evidenceId, encrypted.iv(), encrypted.ciphertext());

        when(evidenceRepository.findById(evidenceId)).thenReturn(Optional.of(evidence));
        when(blobRepository.findById(evidenceId)).thenReturn(Optional.of(validBlob));
        when(custodyService.verifyChain(evidence))
                .thenReturn(new CustodyService.CustodyChainCheck(true, 1, "Custody hash chain verified"));

        EvidenceVerificationResponse valid = evidenceService.verify(evidenceId);
        assertThat(valid.overallValid()).isTrue();
        assertThat(valid.contentValid()).isTrue();
        assertThat(valid.custodyChainValid()).isTrue();

        byte[] corrupted = encrypted.ciphertext().clone();
        corrupted[0] ^= 0x0F;
        when(blobRepository.findById(evidenceId))
                .thenReturn(Optional.of(new EvidenceBlob(evidenceId, encrypted.iv(), corrupted)));

        EvidenceVerificationResponse tampered = evidenceService.verify(evidenceId);
        assertThat(tampered.overallValid()).isFalse();
        assertThat(tampered.contentValid()).isFalse();
        assertThat(tampered.custodyChainValid()).isTrue();
    }
}
