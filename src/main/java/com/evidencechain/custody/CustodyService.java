package com.evidencechain.custody;

import com.evidencechain.auth.User;
import com.evidencechain.auth.UserRepository;
import com.evidencechain.cases.CaseStatus;
import com.evidencechain.common.ApiException;
import com.evidencechain.crypto.CryptoService;
import com.evidencechain.evidence.Evidence;
import com.evidencechain.evidence.EvidenceRepository;
import com.evidencechain.evidence.EvidenceStatus;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

@Service
public class CustodyService {

    private static final Set<CustodyAction> MANUAL_ACTIONS = EnumSet.of(
            CustodyAction.TRANSFERRED, CustodyAction.ANALYZED, CustodyAction.REVIEWED);

    private final CustodyEventRepository custodyEvents;
    private final EvidenceRepository evidenceRepository;
    private final UserRepository users;
    private final CryptoService cryptoService;

    public CustodyService(CustodyEventRepository custodyEvents, EvidenceRepository evidenceRepository,
                          UserRepository users, CryptoService cryptoService) {
        this.custodyEvents = custodyEvents;
        this.evidenceRepository = evidenceRepository;
        this.users = users;
        this.cryptoService = cryptoService;
    }

    @Transactional
    public CustodyEventResponse recordManualEvent(UUID evidenceId, RecordCustodyEventRequest request,
                                                  String authenticatedUsername) {
        if (!MANUAL_ACTIONS.contains(request.action())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_CUSTODY_ACTION",
                    "Manual custody events must use TRANSFERRED, ANALYZED, or REVIEWED");
        }

        Evidence evidence = evidenceRepository.findByIdForUpdate(evidenceId)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.NOT_FOUND, "EVIDENCE_NOT_FOUND", "Evidence was not found"));

        if (evidence.getInvestigationCase().getStatus() == CaseStatus.CLOSED) {
            throw new ApiException(HttpStatus.CONFLICT, "CASE_CLOSED",
                    "Cannot record custody events for a CLOSED case");
        }
        if (evidence.getStatus() == EvidenceStatus.ARCHIVED) {
            throw new ApiException(HttpStatus.CONFLICT, "EVIDENCE_ARCHIVED",
                    "Cannot record custody events for ARCHIVED evidence");
        }

        User actor = users.findByUsername(authenticatedUsername)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED",
                        "Authentication is required"));

        return CustodyEventResponse.from(appendLockedEvent(evidence, actor, request.action(), request.notes()));
    }

    @Transactional
    public CustodyEvent appendLockedEvent(Evidence evidence, User actor, CustodyAction action, String notes) {
        var latest = custodyEvents.findTopByEvidenceIdOrderBySequenceNumberDesc(evidence.getId());
        int nextSequence = latest.map(event -> event.getSequenceNumber() + 1).orElse(1);
        String previousHash = latest.map(CustodyEvent::getEntryHash).orElse(CryptoService.GENESIS_PREVIOUS_HASH);
        Instant occurredAt = CryptoService.normalizeTimestamp(Instant.now());

        String entryHash = cryptoService.computeCustodyHash(new CryptoService.CustodyHashInput(
                evidence.getId(),
                nextSequence,
                action.name(),
                actor.getId(),
                actor.getUsername(),
                notes,
                evidence.getSha256Hash(),
                previousHash,
                occurredAt));

        CustodyEvent event = CustodyEvent.create(
                evidence.getId(),
                nextSequence,
                action,
                actor.getId(),
                actor.getUsername(),
                notes,
                evidence.getSha256Hash(),
                previousHash,
                entryHash,
                occurredAt);
        return custodyEvents.save(event);
    }

    @Transactional(readOnly = true)
    public List<CustodyEventResponse> findByEvidenceId(UUID evidenceId) {
        if (!evidenceRepository.existsById(evidenceId)) {
            throw new ApiException(HttpStatus.NOT_FOUND, "EVIDENCE_NOT_FOUND", "Evidence was not found");
        }
        return custodyEvents.findByEvidenceIdOrderBySequenceNumberAsc(evidenceId)
                .stream()
                .map(CustodyEventResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public CustodyChainCheck verifyChain(Evidence evidence) {
        List<CustodyEvent> events = custodyEvents.findByEvidenceIdOrderBySequenceNumberAsc(evidence.getId());
        if (events.isEmpty()) {
            return new CustodyChainCheck(false, 0, "Custody ledger has no genesis event");
        }

        String expectedPreviousHash = CryptoService.GENESIS_PREVIOUS_HASH;
        for (int index = 0; index < events.size(); index++) {
            CustodyEvent event = events.get(index);
            int expectedSequence = index + 1;
            if (event.getSequenceNumber() != expectedSequence) {
                return new CustodyChainCheck(false, events.size(),
                        "Expected sequence " + expectedSequence + " but found " + event.getSequenceNumber());
            }
            if (index == 0 && event.getAction() != CustodyAction.INGESTED) {
                return new CustodyChainCheck(false, events.size(), "Genesis custody event must be INGESTED");
            }
            if (!expectedPreviousHash.equals(event.getPreviousHash())) {
                return new CustodyChainCheck(false, events.size(),
                        "Previous hash mismatch at sequence " + expectedSequence);
            }
            if (!evidence.getSha256Hash().equals(event.getEvidenceSha256())) {
                return new CustodyChainCheck(false, events.size(),
                        "Evidence SHA-256 mismatch at sequence " + expectedSequence);
            }

            String recomputed = cryptoService.computeCustodyHash(new CryptoService.CustodyHashInput(
                    event.getEvidenceId(),
                    event.getSequenceNumber(),
                    event.getAction().name(),
                    event.getActorId(),
                    event.getActorUsername(),
                    event.getNotes(),
                    event.getEvidenceSha256(),
                    event.getPreviousHash(),
                    event.getOccurredAt()));
            if (!recomputed.equals(event.getEntryHash())) {
                return new CustodyChainCheck(false, events.size(),
                        "Entry hash mismatch at sequence " + expectedSequence);
            }
            expectedPreviousHash = event.getEntryHash();
        }

        if (evidence.getStatus() == EvidenceStatus.ARCHIVED
                && events.stream().noneMatch(event -> event.getAction() == CustodyAction.ARCHIVED)) {
            return new CustodyChainCheck(false, events.size(),
                    "Archived evidence is missing an ARCHIVED custody event");
        }

        return new CustodyChainCheck(true, events.size(),
                "Custody hash chain verified (" + events.size() + " event(s))");
    }

    public record CustodyChainCheck(boolean valid, int eventCount, String detail) {
    }
}
