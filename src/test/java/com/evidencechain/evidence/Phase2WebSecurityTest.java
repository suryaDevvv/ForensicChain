package com.evidencechain.evidence;

import com.evidencechain.auth.JwtConfiguration;
import com.evidencechain.auth.JwtProperties;
import com.evidencechain.auth.JwtService;
import com.evidencechain.auth.Role;
import com.evidencechain.auth.UserDetailsConfiguration;
import com.evidencechain.auth.UserRepository;
import com.evidencechain.common.ApiErrorWriter;
import com.evidencechain.common.GlobalExceptionHandler;
import com.evidencechain.common.SecurityConfiguration;
import com.evidencechain.custody.CustodyAction;
import com.evidencechain.custody.CustodyController;
import com.evidencechain.custody.CustodyEventResponse;
import com.evidencechain.custody.CustodyService;
import com.evidencechain.custody.RecordCustodyEventRequest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(controllers = {EvidenceController.class, CustodyController.class})
@Import({SecurityConfiguration.class, JwtConfiguration.class, JwtService.class,
        UserDetailsConfiguration.class, ApiErrorWriter.class, GlobalExceptionHandler.class})
@EnableConfigurationProperties(JwtProperties.class)
@TestPropertySource(properties = {
        "evidencechain.jwt.secret-base64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "evidencechain.jwt.expiration-seconds=3600",
        "evidencechain.crypto.encryption-key-base64=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
})
class Phase2WebSecurityTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private JwtService jwtService;

    @MockitoBean
    private EvidenceService evidenceService;

    @MockitoBean
    private CustodyService custodyService;

    @MockitoBean
    private UserRepository userRepository;

    @Test
    void enforcesRoleAuthorizationAndSupportsEvidenceUploadDownloadAndCustodyEndpoints() throws Exception {
        UUID caseId = UUID.randomUUID();
        UUID evidenceId = UUID.randomUUID();
        UUID actorId = UUID.randomUUID();
        String sha256 = "a".repeat(64);

        String investigatorToken = "Bearer " + jwtService.issue("inv1", Role.INVESTIGATOR).accessToken();
        String auditorToken = "Bearer " + jwtService.issue("aud1", Role.AUDITOR).accessToken();

        MockMultipartFile file = new MockMultipartFile(
                "file", "disk.log", "text/plain", "synthetic".getBytes(StandardCharsets.UTF_8));

        EvidenceResponse created = new EvidenceResponse(
                evidenceId, caseId, "disk.log", "text/plain", 9L, sha256,
                EvidenceStatus.ACTIVE, "Log file", actorId, Instant.now());
        when(evidenceService.upload(eq(caseId), any(), eq("Log file"), eq("inv1"))).thenReturn(created);
        when(evidenceService.download(evidenceId, "aud1")).thenReturn(
                new EvidenceDownload("disk.log", "text/plain", sha256, "synthetic".getBytes(StandardCharsets.UTF_8)));
        when(evidenceService.verify(evidenceId)).thenReturn(new EvidenceVerificationResponse(
                evidenceId, sha256, true, true, true, 2, Instant.now(), "ok", "ok"));
        when(custodyService.findByEvidenceId(evidenceId)).thenReturn(List.of(
                new CustodyEventResponse(UUID.randomUUID(), evidenceId, 1, CustodyAction.INGESTED,
                        actorId, "inv1", "Ingested", sha256, "0".repeat(64), "b".repeat(64), Instant.now())));
        when(custodyService.recordManualEvent(eq(evidenceId), any(RecordCustodyEventRequest.class), eq("inv1")))
                .thenReturn(new CustodyEventResponse(UUID.randomUUID(), evidenceId, 2, CustodyAction.ANALYZED,
                        actorId, "inv1", "Checked", sha256, "b".repeat(64), "c".repeat(64), Instant.now()));

        mvc.perform(multipart("/api/cases/{caseId}/evidence", caseId).file(file).param("description", "Log file"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));

        mvc.perform(multipart("/api/cases/{caseId}/evidence", caseId).file(file)
                        .param("description", "Log file")
                        .header("Authorization", auditorToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"));

        mvc.perform(multipart("/api/cases/{caseId}/evidence", caseId).file(file)
                        .param("description", "Log file")
                        .header("Authorization", investigatorToken))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.sha256Hash").value(sha256));

        mvc.perform(get("/api/evidence/{id}/download", evidenceId)
                        .header("Authorization", auditorToken))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Evidence-SHA256", sha256))
                .andExpect(content().string("synthetic"));

        mvc.perform(get("/api/evidence/{id}/verify", evidenceId)
                        .header("Authorization", auditorToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.overallValid").value(true));

        mvc.perform(get("/api/evidence/{id}/custody", evidenceId)
                        .header("Authorization", auditorToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].sequenceNumber").value(1));

        mvc.perform(post("/api/evidence/{id}/custody", evidenceId)
                        .header("Authorization", auditorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"action\":\"ANALYZED\",\"notes\":\"Denied\"}"))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/evidence/{id}/custody", evidenceId)
                        .header("Authorization", investigatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"action\":\"ANALYZED\",\"notes\":\"Checked\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.sequenceNumber").value(2));

        mvc.perform(patch("/api/evidence/{id}/status", evidenceId)
                        .header("Authorization", auditorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ARCHIVED\",\"reason\":\"Retain\"}"))
                .andExpect(status().isForbidden());

        mvc.perform(delete("/api/evidence/{id}", evidenceId)
                        .header("Authorization", investigatorToken))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.code").value("METHOD_NOT_ALLOWED"));
    }
}
