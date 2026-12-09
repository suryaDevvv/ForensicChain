package com.evidencechain.evidence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

@Entity
@Table(name = "evidence_blobs")
public class EvidenceBlob {

    @Id
    @Column(name = "evidence_id")
    private UUID evidenceId;

    @Column(nullable = false)
    private byte[] iv;

    @Column(name = "encrypted_content", nullable = false)
    private byte[] encryptedContent;

    protected EvidenceBlob() {
    }

    public EvidenceBlob(UUID evidenceId, byte[] iv, byte[] encryptedContent) {
        this.evidenceId = evidenceId;
        this.iv = iv;
        this.encryptedContent = encryptedContent;
    }

    public UUID getEvidenceId() {
        return evidenceId;
    }

    public byte[] getIv() {
        return iv;
    }

    public byte[] getEncryptedContent() {
        return encryptedContent;
    }
}
