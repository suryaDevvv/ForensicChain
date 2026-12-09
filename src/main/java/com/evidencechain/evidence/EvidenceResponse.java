package com.evidencechain.evidence;

import java.time.Instant;
import java.util.UUID;

public record EvidenceResponse(
        UUID id,
        UUID caseId,
        String filename,
        String contentType,
        long sizeBytes,
        String sha256Hash,
        EvidenceStatus status,
        String description,
        UUID collectedBy,
        Instant collectedAt) {

    public static EvidenceResponse from(Evidence evidence) {
        return new EvidenceResponse(
                evidence.getId(),
                evidence.getInvestigationCase().getId(),
                evidence.getFilename(),
                evidence.getContentType(),
                evidence.getSizeBytes(),
                evidence.getSha256Hash(),
                evidence.getStatus(),
                evidence.getDescription(),
                evidence.getCollectedBy().getId(),
                evidence.getCollectedAt());
    }
}
