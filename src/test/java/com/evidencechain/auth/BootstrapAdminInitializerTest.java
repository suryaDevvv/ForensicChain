package com.evidencechain.auth;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class BootstrapAdminInitializerTest {

    private final UserRepository users = mock(UserRepository.class);
    private final PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);

    @Test
    void skipsInitializationWhenAdminAlreadyExists() {
        when(users.existsByRole(Role.ADMIN)).thenReturn(true);
        BootstrapAdminInitializer initializer = new BootstrapAdminInitializer(
                users, passwordEncoder, new BootstrapAdminProperties("", ""));

        initializer.run(new DefaultApplicationArguments());

        verify(users, never()).save(any(User.class));
    }

    @Test
    void rejectsMissingOrBlankBootstrapCredentialsWhenNoAdminExists() {
        when(users.existsByRole(Role.ADMIN)).thenReturn(false);

        BootstrapAdminInitializer missingUsername = new BootstrapAdminInitializer(
                users, passwordEncoder, new BootstrapAdminProperties(" ", "valid-bootstrap-pass"));
        assertThatThrownBy(() -> missingUsername.run(new DefaultApplicationArguments()))
                .isInstanceOf(IllegalStateException.class);

        BootstrapAdminInitializer blankPassword = new BootstrapAdminInitializer(
                users, passwordEncoder, new BootstrapAdminProperties("admin", "            "));
        assertThatThrownBy(() -> blankPassword.run(new DefaultApplicationArguments()))
                .isInstanceOf(IllegalStateException.class);

        BootstrapAdminInitializer shortPassword = new BootstrapAdminInitializer(
                users, passwordEncoder, new BootstrapAdminProperties("admin", "too-short"));
        assertThatThrownBy(() -> shortPassword.run(new DefaultApplicationArguments()))
                .isInstanceOf(IllegalStateException.class);

        BootstrapAdminInitializer tooLongUsername = new BootstrapAdminInitializer(
                users, passwordEncoder, new BootstrapAdminProperties("a".repeat(51), "valid-bootstrap-pass"));
        assertThatThrownBy(() -> tooLongUsername.run(new DefaultApplicationArguments()))
                .isInstanceOf(IllegalStateException.class);

        verify(users, never()).save(any(User.class));
    }

    @Test
    void rejectsBootstrapUsernameBelongingToNonAdmin() {
        when(users.existsByRole(Role.ADMIN)).thenReturn(false);
        when(users.existsByUsername("admin")).thenReturn(true);

        BootstrapAdminInitializer initializer = new BootstrapAdminInitializer(
                users, passwordEncoder, new BootstrapAdminProperties("admin", "valid-bootstrap-pass"));

        assertThatThrownBy(() -> initializer.run(new DefaultApplicationArguments()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("non-ADMIN");
        verify(users, never()).save(any(User.class));
    }

    @Test
    void createsAdminWithEncodedPasswordWhenNoAdminExists() {
        when(users.existsByRole(Role.ADMIN)).thenReturn(false);
        when(users.existsByUsername("admin")).thenReturn(false);
        when(passwordEncoder.encode("valid-bootstrap-pass")).thenReturn("bcrypt-admin-hash");

        BootstrapAdminInitializer initializer = new BootstrapAdminInitializer(
                users, passwordEncoder, new BootstrapAdminProperties("admin", "valid-bootstrap-pass"));
        initializer.run(new DefaultApplicationArguments());

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(users).save(captor.capture());
        assertThat(captor.getValue().getUsername()).isEqualTo("admin");
        assertThat(captor.getValue().getPasswordHash()).isEqualTo("bcrypt-admin-hash");
        assertThat(captor.getValue().getRole()).isEqualTo(Role.ADMIN);
    }
}
