package com.evidencechain.evidence;

public record EvidenceDownload(
        String filename,
        String contentType,
        String sha256Hash,
        byte[] content) {
}
