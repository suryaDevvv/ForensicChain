package com.evidencechain.evidence;

import com.evidencechain.auth.User;
import com.evidencechain.cases.InvestigationCase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

@Entity
@Table(name = "evidence")
public class Evidence {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "case_id", nullable = false)
    private InvestigationCase investigationCase;

    @Column(nullable = false, length = 255)
    private String filename;

    @Column(name = "content_type", nullable = false, length = 150)
    private String contentType;

    @Column(name = "size_bytes", nullable = false)
    private long sizeBytes;

    @Column(name = "sha256_hash", nullable = false, length = 64)
    private String sha256Hash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private EvidenceStatus status;

    @Column(columnDefinition = "text")
    private String description;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "collected_by", nullable = false)
    private User collectedBy;

    @Column(name = "collected_at", nullable = false)
    private Instant collectedAt;

    protected Evidence() {
    }

    private Evidence(UUID id, InvestigationCase investigationCase, String filename, String contentType,
                     long sizeBytes, String sha256Hash, EvidenceStatus status, String description,
                     User collectedBy, Instant collectedAt) {
        this.id = id;
        this.investigationCase = investigationCase;
        this.filename = filename;
        this.contentType = contentType;
        this.sizeBytes = sizeBytes;
        this.sha256Hash = sha256Hash;
        this.status = status;
        this.description = description;
        this.collectedBy = collectedBy;
        this.collectedAt = collectedAt;
    }

    public static Evidence create(UUID id, InvestigationCase investigationCase, String filename,
                                  String contentType, long sizeBytes, String sha256Hash,
                                  String description, User collectedBy) {
        return new Evidence(id, investigationCase, filename, contentType, sizeBytes, sha256Hash,
                EvidenceStatus.ACTIVE, description, collectedBy,
                Instant.now().truncatedTo(ChronoUnit.MICROS));
    }

    public void archive() {
        this.status = EvidenceStatus.ARCHIVED;
    }

    public UUID getId() {
        return id;
    }

    public InvestigationCase getInvestigationCase() {
        return investigationCase;
    }

    public String getFilename() {
        return filename;
    }

    public String getContentType() {
        return contentType;
    }

    public long getSizeBytes() {
        return sizeBytes;
    }

    public String getSha256Hash() {
        return sha256Hash;
    }

    public EvidenceStatus getStatus() {
        return status;
    }

    public String getDescription() {
        return description;
    }

    public User getCollectedBy() {
        return collectedBy;
    }

    public Instant getCollectedAt() {
        return collectedAt;
    }
}
