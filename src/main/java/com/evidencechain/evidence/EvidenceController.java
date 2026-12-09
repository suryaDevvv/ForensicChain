package com.evidencechain.evidence;

import jakarta.validation.Valid;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api")
public class EvidenceController {

    private final EvidenceService evidenceService;

    public EvidenceController(EvidenceService evidenceService) {
        this.evidenceService = evidenceService;
    }

    @PostMapping(value = "/cases/{caseId}/evidence", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize("hasAnyRole('ADMIN', 'INVESTIGATOR')")
    public ResponseEntity<EvidenceResponse> upload(
            @PathVariable UUID caseId,
            @RequestPart("file") MultipartFile file,
            @RequestParam(value = "description", required = false) String description,
            Authentication authentication) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(evidenceService.upload(caseId, file, description, authentication.getName()));
    }

    @GetMapping("/cases/{caseId}/evidence")
    public List<EvidenceResponse> listByCase(@PathVariable UUID caseId) {
        return evidenceService.findByCaseId(caseId);
    }

    @GetMapping("/evidence/{evidenceId}")
    public EvidenceResponse findById(@PathVariable UUID evidenceId) {
        return evidenceService.findById(evidenceId);
    }

    @GetMapping("/evidence/{evidenceId}/download")
    public ResponseEntity<byte[]> download(@PathVariable UUID evidenceId, Authentication authentication) {
        EvidenceDownload download = evidenceService.download(evidenceId, authentication.getName());
        MediaType mediaType;
        try {
            mediaType = MediaType.parseMediaType(download.contentType());
        } catch (InvalidMediaTypeException exception) {
            mediaType = MediaType.APPLICATION_OCTET_STREAM;
        }
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(mediaType);
        headers.setContentDisposition(ContentDisposition.attachment()
                .filename(download.filename(), StandardCharsets.UTF_8)
                .build());
        headers.set("X-Evidence-SHA256", download.sha256Hash());
        return ResponseEntity.ok().headers(headers).body(download.content());
    }

    @PatchMapping("/evidence/{evidenceId}/status")
    @PreAuthorize("hasAnyRole('ADMIN', 'INVESTIGATOR')")
    public EvidenceResponse updateStatus(
            @PathVariable UUID evidenceId,
            @Valid @RequestBody UpdateEvidenceStatusRequest request,
            Authentication authentication) {
        return evidenceService.updateStatus(evidenceId, request, authentication.getName());
    }

    @GetMapping("/evidence/{evidenceId}/verify")
    public EvidenceVerificationResponse verify(@PathVariable UUID evidenceId) {
        return evidenceService.verify(evidenceId);
    }
}
