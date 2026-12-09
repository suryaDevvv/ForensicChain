package com.evidencechain.custody;

import java.time.Instant;
import java.util.UUID;

public record CustodyEventResponse(
        UUID id,
        UUID evidenceId,
        int sequenceNumber,
        CustodyAction action,
        UUID actorId,
        String actorUsername,
        String notes,
        String evidenceSha256,
        String previousHash,
        String entryHash,
        Instant occurredAt) {

    public static CustodyEventResponse from(CustodyEvent event) {
        return new CustodyEventResponse(
                event.getId(),
                event.getEvidenceId(),
                event.getSequenceNumber(),
                event.getAction(),
                event.getActorId(),
                event.getActorUsername(),
                event.getNotes(),
                event.getEvidenceSha256(),
                event.getPreviousHash(),
                event.getEntryHash(),
                event.getOccurredAt());
    }
}
