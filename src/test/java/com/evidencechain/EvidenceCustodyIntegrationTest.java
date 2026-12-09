package com.evidencechain;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@Testcontainers
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
class EvidenceCustodyIntegrationTest {

    private static final String BOOTSTRAP_PASSWORD = "test-bootstrap-" + UUID.randomUUID();
    private static final String JWT_SECRET = randomSecret();
    private static final String ENCRYPTION_KEY = randomSecret();

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("evidencechain.jwt.secret-base64", () -> JWT_SECRET);
        registry.add("evidencechain.jwt.expiration-seconds", () -> "3600");
        registry.add("evidencechain.crypto.encryption-key-base64", () -> ENCRYPTION_KEY);
        registry.add("evidencechain.bootstrap-admin.username", () -> "integration-admin");
        registry.add("evidencechain.bootstrap-admin.password", () -> BOOTSTRAP_PASSWORD);
    }

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private EntityManager entityManager;

    @Test
    void uploadsEncryptsLogsCustodyVerifiesIntegrityAndDetectsTampering() throws Exception {
        String adminToken = login("integration-admin", BOOTSTRAP_PASSWORD);
        mvc.perform(post("/api/admin/users")
                        .header("Authorization", bearer(adminToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"phase2-auditor","password":"auditor-test-password","role":"AUDITOR"}
                                """))
                .andExpect(status().isCreated());
        String auditorToken = login("phase2-auditor", "auditor-test-password");

        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"phase2-investigator","password":"investigator-test-password"}
                                """))
                .andExpect(status().isCreated());
        String investigatorToken = login("phase2-investigator", "investigator-test-password");

        MvcResult caseResult = mvc.perform(post("/api/cases")
                        .header("Authorization", bearer(investigatorToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Phase 2 Case\",\"description\":\"Synthetic artifact test\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        String caseId = objectMapper.readTree(caseResult.getResponse().getContentAsString()).path("id").asText();

        byte[] rawBytes = "Synthetic forensic acquisition payload 0xCAFEBABE".getBytes(StandardCharsets.UTF_8);
        MockMultipartFile file = new MockMultipartFile(
                "file", "capture.bin", "application/octet-stream", rawBytes);

        MvcResult uploadResult = mvc.perform(multipart("/api/cases/{caseId}/evidence", caseId)
                        .file(file)
                        .param("description", "Memory dump chunk")
                        .header("Authorization", bearer(investigatorToken)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.sizeBytes").value(rawBytes.length))
                .andReturn();
        JsonNode uploaded = objectMapper.readTree(uploadResult.getResponse().getContentAsString());
        String evidenceId = uploaded.path("id").asText();
        String sha256 = uploaded.path("sha256Hash").asText();

        byte[] storedCiphertext = jdbcTemplate.queryForObject(
                "SELECT encrypted_content FROM evidence_blobs WHERE evidence_id = ?",
                byte[].class, UUID.fromString(evidenceId));
        assertThat(storedCiphertext).isNotNull().isNotEqualTo(rawBytes);

        mvc.perform(get("/api/evidence/{id}/download", evidenceId)
                        .header("Authorization", bearer(auditorToken)))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Evidence-SHA256", sha256))
                .andExpect(content().bytes(rawBytes));

        mvc.perform(post("/api/evidence/{id}/custody", evidenceId)
                        .header("Authorization", bearer(investigatorToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"action\":\"TRANSFERRED\",\"notes\":\"Moved to forensic lab\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.sequenceNumber").value(3));

        MvcResult custodyList = mvc.perform(get("/api/evidence/{id}/custody", evidenceId)
                        .header("Authorization", bearer(auditorToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(3))
                .andExpect(jsonPath("$[0].action").value("INGESTED"))
                .andExpect(jsonPath("$[1].action").value("ACCESSED"))
                .andExpect(jsonPath("$[2].action").value("TRANSFERRED"))
                .andReturn();
        JsonNode events = objectMapper.readTree(custodyList.getResponse().getContentAsString());
        assertThat(events.get(1).path("previousHash").asText()).isEqualTo(events.get(0).path("entryHash").asText());
        assertThat(events.get(2).path("previousHash").asText()).isEqualTo(events.get(1).path("entryHash").asText());

        mvc.perform(get("/api/evidence/{id}/verify", evidenceId)
                        .header("Authorization", bearer(auditorToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.overallValid").value(true))
                .andExpect(jsonPath("$.contentValid").value(true))
                .andExpect(jsonPath("$.custodyChainValid").value(true))
                .andExpect(jsonPath("$.custodyEventCount").value(3));

        mvc.perform(patch("/api/evidence/{id}/status", evidenceId)
                        .header("Authorization", bearer(investigatorToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ARCHIVED\",\"reason\":\"Retention freeze\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ARCHIVED"));

        mvc.perform(post("/api/evidence/{id}/custody", evidenceId)
                        .header("Authorization", bearer(investigatorToken))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"action\":\"ANALYZED\",\"notes\":\"Should fail\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("EVIDENCE_ARCHIVED"));

        entityManager.flush();
        jdbcTemplate.update(
                "UPDATE custody_events SET notes = 'Tampered note' WHERE evidence_id = ? AND sequence_number = 3",
                UUID.fromString(evidenceId));
        entityManager.clear();

        mvc.perform(get("/api/evidence/{id}/verify", evidenceId)
                        .header("Authorization", bearer(auditorToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.overallValid").value(false))
                .andExpect(jsonPath("$.contentValid").value(true))
                .andExpect(jsonPath("$.custodyChainValid").value(false));

        byte[] tamperedCiphertext = storedCiphertext.clone();
        tamperedCiphertext[0] ^= 0x55;
        entityManager.flush();
        jdbcTemplate.update(
                "UPDATE evidence_blobs SET encrypted_content = ? WHERE evidence_id = ?",
                tamperedCiphertext, UUID.fromString(evidenceId));
        entityManager.clear();

        mvc.perform(get("/api/evidence/{id}/verify", evidenceId)
                        .header("Authorization", bearer(auditorToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.overallValid").value(false))
                .andExpect(jsonPath("$.contentValid").value(false));

        mvc.perform(get("/api/evidence/{id}/download", evidenceId)
                        .header("Authorization", bearer(auditorToken)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("EVIDENCE_TAMPERED"));
    }

    @Test
    void rejectsUploadingEvidenceToClosedCase() throws Exception {
        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"closed-case-inv","password":"investigator-test-password"}
                                """))
                .andExpect(status().isCreated());
        String token = login("closed-case-inv", "investigator-test-password");

        MvcResult created = mvc.perform(post("/api/cases")
                        .header("Authorization", bearer(token))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Closed case\",\"description\":\"Synthetic\"}"))
                .andExpect(status().isCreated())
                .andReturn();
        String caseId = objectMapper.readTree(created.getResponse().getContentAsString()).path("id").asText();

        mvc.perform(put("/api/cases/{id}", caseId)
                        .header("Authorization", bearer(token))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Closed case\",\"description\":\"Synthetic\",\"status\":\"CLOSED\"}"))
                .andExpect(status().isOk());

        MockMultipartFile file = new MockMultipartFile(
                "file", "late.txt", "text/plain", "too late".getBytes(StandardCharsets.UTF_8));
        mvc.perform(multipart("/api/cases/{caseId}/evidence", caseId)
                        .file(file)
                        .header("Authorization", bearer(token)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("CASE_CLOSED"));
    }

    private String login(String username, String password) throws Exception {
        MvcResult result = mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginPayload(username, password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString()).path("accessToken").asText();
    }

    private static String bearer(String token) {
        return "Bearer " + token;
    }

    private static String randomSecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private record LoginPayload(String username, String password) {
    }
}
