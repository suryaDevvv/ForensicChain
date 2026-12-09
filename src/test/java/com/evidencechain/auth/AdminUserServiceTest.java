package com.evidencechain.auth;

import com.evidencechain.common.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AdminUserServiceTest {

    @Test
    void adminCanCreateAUserWithTheRequestedRoleAndHashedPassword() {
        UserRepository users = mock(UserRepository.class);
        PasswordEncoder encoder = mock(PasswordEncoder.class);
        when(users.existsByUsername("auditor-one")).thenReturn(false);
        when(encoder.encode("a-very-long-test-password")).thenReturn("bcrypt-hash");
        when(users.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));
        AdminUserService service = new AdminUserService(users, encoder);

        UserResponse response = service.createUser(
                new CreateUserRequest("auditor-one", "a-very-long-test-password", Role.AUDITOR));

        assertThat(response.role()).isEqualTo(Role.AUDITOR);
        verify(encoder).encode("a-very-long-test-password");
        verify(users).save(any(User.class));
    }

    @Test
    void duplicateUsernameReturnsConflict() {
        UserRepository users = mock(UserRepository.class);
        PasswordEncoder encoder = mock(PasswordEncoder.class);
        when(users.existsByUsername("auditor-one")).thenReturn(true);
        AdminUserService service = new AdminUserService(users, encoder);

        assertThatThrownBy(() -> service.createUser(
                new CreateUserRequest("auditor-one", "a-very-long-test-password", Role.AUDITOR)))
                .isInstanceOf(ApiException.class)
                .satisfies(exception -> {
                    ApiException apiException = (ApiException) exception;
                    assertThat(apiException.getStatus()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(apiException.getCode()).isEqualTo("USERNAME_TAKEN");
                });
        verify(encoder, never()).encode(any());
        verify(users, never()).save(any(User.class));
    }
}
