package com.evidencechain.evidence;

import java.time.Instant;
import java.util.UUID;

public record EvidenceVerificationResponse(
        UUID evidenceId,
        String sha256Hash,
        boolean contentValid,
        boolean custodyChainValid,
        boolean overallValid,
        int custodyEventCount,
        Instant verifiedAt,
        String contentDetail,
        String custodyDetail) {
}
