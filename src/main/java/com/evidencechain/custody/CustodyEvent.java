package com.evidencechain.custody;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "custody_events")
public class CustodyEvent {

    @Id
    private UUID id;

    @Column(name = "evidence_id", nullable = false)
    private UUID evidenceId;

    @Column(name = "sequence_number", nullable = false)
    private int sequenceNumber;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    private CustodyAction action;

    @Column(name = "actor_id", nullable = false)
    private UUID actorId;

    @Column(name = "actor_username", nullable = false, length = 50)
    private String actorUsername;

    @Column(columnDefinition = "text")
    private String notes;

    @Column(name = "evidence_sha256", nullable = false, length = 64)
    private String evidenceSha256;

    @Column(name = "previous_hash", nullable = false, length = 64)
    private String previousHash;

    @Column(name = "entry_hash", nullable = false, length = 64)
    private String entryHash;

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt;

    protected CustodyEvent() {
    }

    private CustodyEvent(UUID id, UUID evidenceId, int sequenceNumber, CustodyAction action,
                         UUID actorId, String actorUsername, String notes, String evidenceSha256,
                         String previousHash, String entryHash, Instant occurredAt) {
        this.id = id;
        this.evidenceId = evidenceId;
        this.sequenceNumber = sequenceNumber;
        this.action = action;
        this.actorId = actorId;
        this.actorUsername = actorUsername;
        this.notes = notes;
        this.evidenceSha256 = evidenceSha256;
        this.previousHash = previousHash;
        this.entryHash = entryHash;
        this.occurredAt = occurredAt;
    }

    public static CustodyEvent create(UUID evidenceId, int sequenceNumber, CustodyAction action,
                                      UUID actorId, String actorUsername, String notes,
                                      String evidenceSha256, String previousHash,
                                      String entryHash, Instant occurredAt) {
        return new CustodyEvent(UUID.randomUUID(), evidenceId, sequenceNumber, action, actorId,
                actorUsername, notes, evidenceSha256, previousHash, entryHash, occurredAt);
    }

    public UUID getId() {
        return id;
    }

    public UUID getEvidenceId() {
        return evidenceId;
    }

    public int getSequenceNumber() {
        return sequenceNumber;
    }

    public CustodyAction getAction() {
        return action;
    }

    public UUID getActorId() {
        return actorId;
    }

    public String getActorUsername() {
        return actorUsername;
    }

    public String getNotes() {
        return notes;
    }

    public String getEvidenceSha256() {
        return evidenceSha256;
    }

    public String getPreviousHash() {
        return previousHash;
    }

    public String getEntryHash() {
        return entryHash;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }
}
