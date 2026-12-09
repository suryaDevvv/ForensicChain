package com.evidencechain.evidence;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record UpdateEvidenceStatusRequest(
        @NotNull EvidenceStatus status,
        @Size(max = 2000) String reason) {
}
