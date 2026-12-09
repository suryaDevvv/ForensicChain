package com.evidencechain.evidence;

import com.evidencechain.auth.User;
import com.evidencechain.auth.UserRepository;
import com.evidencechain.cases.CaseRepository;
import com.evidencechain.cases.CaseStatus;
import com.evidencechain.cases.InvestigationCase;
import com.evidencechain.common.ApiException;
import com.evidencechain.crypto.CryptoService;
import com.evidencechain.custody.CustodyAction;
import com.evidencechain.custody.CustodyService;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

@Service
public class EvidenceService {

    private static final int MAX_DESCRIPTION_LENGTH = 4000;
    private static final int MAX_FILENAME_LENGTH = 255;
    private static final int MAX_CONTENT_TYPE_LENGTH = 150;

    private final EvidenceRepository evidenceRepository;
    private final EvidenceBlobRepository blobRepository;
    private final CaseRepository caseRepository;
    private final UserRepository userRepository;
    private final CryptoService cryptoService;
    private final CustodyService custodyService;

    public EvidenceService(EvidenceRepository evidenceRepository,
                           EvidenceBlobRepository blobRepository,
                           CaseRepository caseRepository,
                           UserRepository userRepository,
                           CryptoService cryptoService,
                           CustodyService custodyService) {
        this.evidenceRepository = evidenceRepository;
        this.blobRepository = blobRepository;
        this.caseRepository = caseRepository;
        this.userRepository = userRepository;
        this.cryptoService = cryptoService;
        this.custodyService = custodyService;
    }

    @Transactional
    public EvidenceResponse upload(UUID caseId, MultipartFile file, String description,
                                   String authenticatedUsername) {
        if (file == null || file.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "EMPTY_FILE", "Evidence file must not be empty");
        }
        if (description != null && description.length() > MAX_DESCRIPTION_LENGTH) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "BAD_REQUEST",
                    "description size must be between 0 and " + MAX_DESCRIPTION_LENGTH);
        }

        InvestigationCase investigationCase = caseRepository.findById(caseId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "CASE_NOT_FOUND", "Case was not found"));
        if (investigationCase.getStatus() == CaseStatus.CLOSED) {
            throw new ApiException(HttpStatus.CONFLICT, "CASE_CLOSED",
                    "Cannot add evidence to a CLOSED case");
        }

        User collector = userRepository.findByUsername(authenticatedUsername)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED",
                        "Authentication is required"));

        final byte[] bytes;
        try {
            bytes = file.getBytes();
        } catch (IOException exception) {
            throw new IllegalStateException("Failed to read uploaded evidence file", exception);
        }
        if (bytes.length == 0) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "EMPTY_FILE", "Evidence file must not be empty");
        }

        UUID evidenceId = UUID.randomUUID();
        String filename = sanitizeFilename(file.getOriginalFilename());
        String contentType = sanitizeContentType(file.getContentType());
        String sha256 = cryptoService.sha256Hex(bytes);

        CryptoService.EncryptedPayload encrypted = cryptoService.encrypt(bytes, evidenceId, sha256);

        Evidence saved = evidenceRepository.save(Evidence.create(
                evidenceId, investigationCase, filename, contentType, bytes.length,
                sha256, description, collector));
        blobRepository.save(new EvidenceBlob(evidenceId, encrypted.iv(), encrypted.ciphertext()));
        custodyService.appendLockedEvent(saved, collector, CustodyAction.INGESTED,
                "Evidence ingested: " + filename);

        return EvidenceResponse.from(saved);
    }

    @Transactional(readOnly = true)
    public List<EvidenceResponse> findByCaseId(UUID caseId) {
        if (!caseRepository.existsById(caseId)) {
            throw new ApiException(HttpStatus.NOT_FOUND, "CASE_NOT_FOUND", "Case was not found");
        }
        return evidenceRepository.findAllByInvestigationCaseIdOrderByCollectedAtDesc(caseId)
                .stream()
                .map(EvidenceResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public EvidenceResponse findById(UUID evidenceId) {
        return EvidenceResponse.from(findEvidence(evidenceId));
    }

    @Transactional
    public EvidenceDownload download(UUID evidenceId, String authenticatedUsername) {
        Evidence evidence = evidenceRepository.findByIdForUpdate(evidenceId)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.NOT_FOUND, "EVIDENCE_NOT_FOUND", "Evidence was not found"));
        User actor = userRepository.findByUsername(authenticatedUsername)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED",
                        "Authentication is required"));

        EvidenceBlob blob = blobRepository.findById(evidenceId)
                .orElseThrow(() -> new ApiException(HttpStatus.CONFLICT, "EVIDENCE_TAMPERED",
                        "Evidence integrity verification failed"));

        byte[] plaintext = cryptoService.decrypt(
                blob.getIv(), blob.getEncryptedContent(), evidence.getId(), evidence.getSha256Hash());
        String recomputedHash = cryptoService.sha256Hex(plaintext);
        if (!recomputedHash.equals(evidence.getSha256Hash())) {
            throw new ApiException(HttpStatus.CONFLICT, "EVIDENCE_TAMPERED",
                    "Evidence integrity verification failed");
        }

        custodyService.appendLockedEvent(evidence, actor, CustodyAction.ACCESSED, "Evidence downloaded");
        return new EvidenceDownload(evidence.getFilename(), evidence.getContentType(),
                evidence.getSha256Hash(), plaintext);
    }

    @Transactional
    public EvidenceResponse updateStatus(UUID evidenceId, UpdateEvidenceStatusRequest request,
                                         String authenticatedUsername) {
        Evidence evidence = evidenceRepository.findByIdForUpdate(evidenceId)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.NOT_FOUND, "EVIDENCE_NOT_FOUND", "Evidence was not found"));

        if (evidence.getInvestigationCase().getStatus() == CaseStatus.CLOSED) {
            throw new ApiException(HttpStatus.CONFLICT, "CASE_CLOSED",
                    "Cannot change evidence status in a CLOSED case");
        }
        if (evidence.getStatus() == EvidenceStatus.ARCHIVED) {
            throw new ApiException(HttpStatus.CONFLICT, "EVIDENCE_ARCHIVED",
                    "ARCHIVED evidence cannot be changed");
        }
        if (request.status() != EvidenceStatus.ARCHIVED) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_STATUS_TRANSITION",
                    "Evidence is already ACTIVE; only ARCHIVED transition is supported");
        }

        User actor = userRepository.findByUsername(authenticatedUsername)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED",
                        "Authentication is required"));

        evidence.archive();
        Evidence saved = evidenceRepository.save(evidence);
        String note = (request.reason() == null || request.reason().isBlank())
                ? "Evidence archived"
                : request.reason();
        custodyService.appendLockedEvent(saved, actor, CustodyAction.ARCHIVED, note);

        return EvidenceResponse.from(saved);
    }

    @Transactional(readOnly = true)
    public EvidenceVerificationResponse verify(UUID evidenceId) {
        Evidence evidence = findEvidence(evidenceId);

        boolean contentValid = false;
        String contentDetail;
        var blobOpt = blobRepository.findById(evidenceId);
        if (blobOpt.isEmpty()) {
            contentDetail = "Encrypted evidence payload is missing";
        } else {
            EvidenceBlob blob = blobOpt.get();
            try {
                byte[] plaintext = cryptoService.decrypt(
                        blob.getIv(), blob.getEncryptedContent(), evidence.getId(), evidence.getSha256Hash());
                String recomputed = cryptoService.sha256Hex(plaintext);
                if (!recomputed.equals(evidence.getSha256Hash())) {
                    contentDetail = "Decrypted SHA-256 hash mismatch";
                } else if (plaintext.length != evidence.getSizeBytes()) {
                    contentDetail = "Decrypted byte length mismatch";
                } else {
                    contentValid = true;
                    contentDetail = "AES-256-GCM tag and SHA-256 digest verified";
                }
            } catch (ApiException exception) {
                contentDetail = "Encrypted payload authentication failed (possible tampering)";
            }
        }

        CustodyService.CustodyChainCheck chainCheck = custodyService.verifyChain(evidence);
        return new EvidenceVerificationResponse(
                evidence.getId(),
                evidence.getSha256Hash(),
                contentValid,
                chainCheck.valid(),
                contentValid && chainCheck.valid(),
                chainCheck.eventCount(),
                Instant.now().truncatedTo(ChronoUnit.MICROS),
                contentDetail,
                chainCheck.detail());
    }

    private Evidence findEvidence(UUID evidenceId) {
        return evidenceRepository.findById(evidenceId)
                .orElseThrow(() -> new ApiException(
                        HttpStatus.NOT_FOUND, "EVIDENCE_NOT_FOUND", "Evidence was not found"));
    }

    static String sanitizeFilename(String originalFilename) {
        if (originalFilename == null || originalFilename.isBlank()) {
            return "evidence.bin";
        }
        String nameOnly = originalFilename.replace('\\', '/');
        int lastSlash = nameOnly.lastIndexOf('/');
        if (lastSlash >= 0) {
            nameOnly = nameOnly.substring(lastSlash + 1);
        }
        String sanitized = nameOnly.replaceAll("[\\p{Cntrl}\"/\\\\]", "_").trim();
        if (sanitized.isEmpty() || ".".equals(sanitized) || "..".equals(sanitized)) {
            return "evidence.bin";
        }
        return sanitized.length() > MAX_FILENAME_LENGTH
                ? sanitized.substring(0, MAX_FILENAME_LENGTH)
                : sanitized;
    }

    private static String sanitizeContentType(String contentType) {
        if (contentType == null || contentType.isBlank()) {
            return "application/octet-stream";
        }
        String cleaned = contentType.replaceAll("[\\p{Cntrl}]", "").trim();
        if (cleaned.isEmpty()) {
            return "application/octet-stream";
        }
        return cleaned.length() > MAX_CONTENT_TYPE_LENGTH
                ? cleaned.substring(0, MAX_CONTENT_TYPE_LENGTH)
                : cleaned;
    }
}
