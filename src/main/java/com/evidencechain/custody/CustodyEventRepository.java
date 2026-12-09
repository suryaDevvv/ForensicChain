package com.evidencechain.custody;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface CustodyEventRepository extends JpaRepository<CustodyEvent, UUID> {

    List<CustodyEvent> findByEvidenceIdOrderBySequenceNumberAsc(UUID evidenceId);

    Optional<CustodyEvent> findTopByEvidenceIdOrderBySequenceNumberDesc(UUID evidenceId);
}
