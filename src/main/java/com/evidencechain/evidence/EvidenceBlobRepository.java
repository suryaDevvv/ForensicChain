package com.evidencechain.evidence;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface EvidenceBlobRepository extends JpaRepository<EvidenceBlob, UUID> {
}
