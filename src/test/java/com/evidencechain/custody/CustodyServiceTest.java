package com.evidencechain.custody;

import com.evidencechain.auth.Role;
import com.evidencechain.auth.User;
import com.evidencechain.auth.UserRepository;
import com.evidencechain.cases.CaseStatus;
import com.evidencechain.cases.InvestigationCase;
import com.evidencechain.common.ApiException;
import com.evidencechain.crypto.CryptoConfiguration;
import com.evidencechain.crypto.CryptoService;
import com.evidencechain.evidence.Evidence;
import com.evidencechain.evidence.EvidenceRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CustodyServiceTest {

    private CustodyEventRepository custodyEvents;
    private EvidenceRepository evidenceRepository;
    private UserRepository users;
    private CryptoService cryptoService;
    private CustodyService custodyService;
    private User investigator;
    private InvestigationCase openCase;
    private Evidence evidence;

    @BeforeEach
    void setUp() {
        custodyEvents = mock(CustodyEventRepository.class);
        evidenceRepository = mock(EvidenceRepository.class);
        users = mock(UserRepository.class);
        byte[] keyBytes = new byte[32];
        new SecureRandom().nextBytes(keyBytes);
        cryptoService = new CryptoService(
                new CryptoConfiguration.EvidenceEncryptionKey(new SecretKeySpec(keyBytes, "AES")));
        custodyService = new CustodyService(custodyEvents, evidenceRepository, users, cryptoService);

        investigator = User.create("investigator", "bcrypt", Role.INVESTIGATOR);
        openCase = InvestigationCase.create("Case", "Desc", investigator);
        evidence = Evidence.create(
                UUID.randomUUID(), openCase, "file.bin", "application/octet-stream",
                128, "b".repeat(64), null, investigator);
    }

    @Test
    void appendLockedEventLinksGenesisAndSubsequentEvents() {
        when(custodyEvents.findTopByEvidenceIdOrderBySequenceNumberDesc(evidence.getId()))
                .thenReturn(Optional.empty());
        when(custodyEvents.save(any(CustodyEvent.class))).thenAnswer(inv -> inv.getArgument(0));

        CustodyEvent first = custodyService.appendLockedEvent(
                evidence, investigator, CustodyAction.INGESTED, "Ingested");

        assertThat(first.getSequenceNumber()).isEqualTo(1);
        assertThat(first.getPreviousHash()).isEqualTo(CryptoService.GENESIS_PREVIOUS_HASH);

        when(custodyEvents.findTopByEvidenceIdOrderBySequenceNumberDesc(evidence.getId()))
                .thenReturn(Optional.of(first));

        CustodyEvent second = custodyService.appendLockedEvent(
                evidence, investigator, CustodyAction.TRANSFERRED, "Transferred to lab");

        assertThat(second.getSequenceNumber()).isEqualTo(2);
        assertThat(second.getPreviousHash()).isEqualTo(first.getEntryHash());
        assertThat(second.getEntryHash()).isNotEqualTo(first.getEntryHash());
    }

    @Test
    void recordManualEventRejectsSystemActionsClosedCaseAndArchivedEvidence() {
        assertThatThrownBy(() -> custodyService.recordManualEvent(
                evidence.getId(), new RecordCustodyEventRequest(CustodyAction.INGESTED, "manual"), "investigator"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).getCode()).isEqualTo("INVALID_CUSTODY_ACTION"));

        when(evidenceRepository.findByIdForUpdate(evidence.getId())).thenReturn(Optional.of(evidence));
        evidence.archive();
        assertThatThrownBy(() -> custodyService.recordManualEvent(
                evidence.getId(), new RecordCustodyEventRequest(CustodyAction.ANALYZED, "notes"), "investigator"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> {
                    ApiException apiException = (ApiException) ex;
                    assertThat(apiException.getStatus()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(apiException.getCode()).isEqualTo("EVIDENCE_ARCHIVED");
                });

        openCase.update("Case", "Desc", CaseStatus.CLOSED);
        assertThatThrownBy(() -> custodyService.recordManualEvent(
                evidence.getId(), new RecordCustodyEventRequest(CustodyAction.TRANSFERRED, "notes"), "investigator"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).getCode()).isEqualTo("CASE_CLOSED"));
        verify(custodyEvents, never()).save(any());
    }

    @Test
    void verifyChainValidatesIntactChainAndDetectsTampering() {
        Instant t1 = CryptoService.normalizeTimestamp(Instant.now());
        String hash1 = cryptoService.computeCustodyHash(new CryptoService.CustodyHashInput(
                evidence.getId(), 1, "INGESTED", investigator.getId(), "investigator",
                "Ingested", evidence.getSha256Hash(), CryptoService.GENESIS_PREVIOUS_HASH, t1));
        CustodyEvent event1 = CustodyEvent.create(
                evidence.getId(), 1, CustodyAction.INGESTED, investigator.getId(), "investigator",
                "Ingested", evidence.getSha256Hash(), CryptoService.GENESIS_PREVIOUS_HASH, hash1, t1);

        Instant t2 = CryptoService.normalizeTimestamp(t1.plusSeconds(5));
        String hash2 = cryptoService.computeCustodyHash(new CryptoService.CustodyHashInput(
                evidence.getId(), 2, "ANALYZED", investigator.getId(), "investigator",
                "Scanned", evidence.getSha256Hash(), hash1, t2));
        CustodyEvent event2 = CustodyEvent.create(
                evidence.getId(), 2, CustodyAction.ANALYZED, investigator.getId(), "investigator",
                "Scanned", evidence.getSha256Hash(), hash1, hash2, t2);

        when(custodyEvents.findByEvidenceIdOrderBySequenceNumberAsc(evidence.getId()))
                .thenReturn(List.of(event1, event2));

        assertThat(custodyService.verifyChain(evidence).valid()).isTrue();

        CustodyEvent tamperedNotesEvent2 = CustodyEvent.create(
                evidence.getId(), 2, CustodyAction.ANALYZED, investigator.getId(), "investigator",
                "Altered note", evidence.getSha256Hash(), hash1, hash2, t2);
        when(custodyEvents.findByEvidenceIdOrderBySequenceNumberAsc(evidence.getId()))
                .thenReturn(List.of(event1, tamperedNotesEvent2));

        CustodyService.CustodyChainCheck tamperedCheck = custodyService.verifyChain(evidence);
        assertThat(tamperedCheck.valid()).isFalse();
        assertThat(tamperedCheck.detail()).contains("Entry hash mismatch at sequence 2");

        when(custodyEvents.findByEvidenceIdOrderBySequenceNumberAsc(evidence.getId()))
                .thenReturn(List.of(event1));
        evidence.archive();
        CustodyService.CustodyChainCheck missingArchiveEvent = custodyService.verifyChain(evidence);
        assertThat(missingArchiveEvent.valid()).isFalse();
        assertThat(missingArchiveEvent.detail()).contains("ARCHIVED");
    }
}
