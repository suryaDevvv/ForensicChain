package com.evidencechain.auth;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;

import javax.crypto.SecretKey;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class JwtServiceTest {

    @Test
    void issuesSignedJwtWithSubjectRolesAndExpiration() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        JwtProperties properties = new JwtProperties(Base64.getEncoder().encodeToString(bytes), 1800);
        JwtConfiguration configuration = new JwtConfiguration();
        SecretKey secretKey = configuration.jwtSecretKey(properties);
        JwtEncoder encoder = configuration.jwtEncoder(secretKey);
        JwtDecoder decoder = configuration.jwtDecoder(secretKey);
        JwtService service = new JwtService(encoder, properties);

        JwtService.IssuedToken issued = service.issue("investigator-one", Role.INVESTIGATOR);
        Jwt decoded = decoder.decode(issued.accessToken());

        assertThat(issued.expiresIn()).isEqualTo(1800L);
        assertThat(decoded.getSubject()).isEqualTo("investigator-one");
        assertThat(decoded.getClaimAsStringList("roles")).containsExactly("INVESTIGATOR");
        assertThat(decoded.getIssuedAt()).isNotNull();
        assertThat(decoded.getExpiresAt()).isNotNull();
        assertThat(Duration.between(decoded.getIssuedAt(), decoded.getExpiresAt()).getSeconds())
                .isEqualTo(1800L);
    }
}
