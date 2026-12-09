CREATE TABLE evidence (
    id UUID PRIMARY KEY,
    case_id UUID NOT NULL REFERENCES cases (id),
    filename VARCHAR(255) NOT NULL,
    content_type VARCHAR(150) NOT NULL,
    size_bytes BIGINT NOT NULL,
    sha256_hash VARCHAR(64) NOT NULL,
    status VARCHAR(20) NOT NULL,
    description TEXT,
    collected_by UUID NOT NULL REFERENCES users (id),
    collected_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_evidence_case_collected_at ON evidence (case_id, collected_at DESC);

CREATE TABLE evidence_blobs (
    evidence_id UUID PRIMARY KEY REFERENCES evidence (id),
    iv BYTEA NOT NULL,
    encrypted_content BYTEA NOT NULL
);

CREATE TABLE custody_events (
    id UUID PRIMARY KEY,
    evidence_id UUID NOT NULL REFERENCES evidence (id),
    sequence_number INTEGER NOT NULL,
    action VARCHAR(30) NOT NULL,
    actor_id UUID NOT NULL REFERENCES users (id),
    actor_username VARCHAR(50) NOT NULL,
    notes TEXT,
    evidence_sha256 VARCHAR(64) NOT NULL,
    previous_hash VARCHAR(64) NOT NULL,
    entry_hash VARCHAR(64) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_custody_evidence_sequence UNIQUE (evidence_id, sequence_number)
);

CREATE INDEX idx_custody_evidence_seq ON custody_events (evidence_id, sequence_number ASC);
