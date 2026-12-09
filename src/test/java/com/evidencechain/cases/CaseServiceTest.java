package com.evidencechain.cases;

import com.evidencechain.auth.Role;
import com.evidencechain.auth.User;
import com.evidencechain.auth.UserRepository;
import com.evidencechain.common.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CaseServiceTest {

    @Test
    void createTakesCreatorFromAuthenticatedUsernameAndStartsOpen() {
        CaseRepository cases = mock(CaseRepository.class);
        UserRepository users = mock(UserRepository.class);
        User investigator = User.create("investigator", "hash", Role.INVESTIGATOR);
        when(users.findByUsername("investigator")).thenReturn(Optional.of(investigator));
        when(cases.save(any(InvestigationCase.class))).thenAnswer(invocation -> invocation.getArgument(0));
        CaseService service = new CaseService(cases, users);

        CaseResponse response = service.create(new CreateCaseRequest("Example case", "Synthetic data"),
                "investigator");

        assertThat(response.status()).isEqualTo(CaseStatus.OPEN);
        assertThat(response.createdBy()).isEqualTo(investigator.getId());
    }

    @Test
    void createThrowsUnauthorizedWhenAuthenticatedUserDoesNotExist() {
        CaseRepository cases = mock(CaseRepository.class);
        UserRepository users = mock(UserRepository.class);
        when(users.findByUsername("ghost")).thenReturn(Optional.empty());
        CaseService service = new CaseService(cases, users);

        assertThatThrownBy(() -> service.create(new CreateCaseRequest("Title", "Desc"), "ghost"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED));
        verify(cases, never()).save(any(InvestigationCase.class));
    }

    @Test
    void findAllAndFindByIdReturnCasesAndThrowNotFoundWhenMissing() {
        CaseRepository cases = mock(CaseRepository.class);
        UserRepository users = mock(UserRepository.class);
        User investigator = User.create("investigator", "hash", Role.INVESTIGATOR);
        InvestigationCase existing = InvestigationCase.create("Case One", "Synthetic", investigator);
        when(cases.findAllByOrderByCreatedAtDesc()).thenReturn(List.of(existing));
        when(cases.findById(existing.getId())).thenReturn(Optional.of(existing));
        UUID missingId = UUID.randomUUID();
        when(cases.findById(missingId)).thenReturn(Optional.empty());
        CaseService service = new CaseService(cases, users);

        assertThat(service.findAll()).hasSize(1);
        assertThat(service.findById(existing.getId()).id()).isEqualTo(existing.getId());
        assertThatThrownBy(() -> service.findById(missingId))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> {
                    ApiException apiException = (ApiException) ex;
                    assertThat(apiException.getStatus()).isEqualTo(HttpStatus.NOT_FOUND);
                    assertThat(apiException.getCode()).isEqualTo("CASE_NOT_FOUND");
                });
    }

    @Test
    void openCaseCanBeUpdatedAndClosed() {
        CaseRepository cases = mock(CaseRepository.class);
        UserRepository users = mock(UserRepository.class);
        User investigator = User.create("investigator", "hash", Role.INVESTIGATOR);
        InvestigationCase openCase = InvestigationCase.create("Initial", "Initial desc", investigator);
        when(cases.findById(openCase.getId())).thenReturn(Optional.of(openCase));
        when(cases.save(any(InvestigationCase.class))).thenAnswer(invocation -> invocation.getArgument(0));
        CaseService service = new CaseService(cases, users);

        CaseResponse updated = service.update(openCase.getId(),
                new UpdateCaseRequest("Updated title", "Updated desc", CaseStatus.OPEN));
        assertThat(updated.title()).isEqualTo("Updated title");
        assertThat(updated.description()).isEqualTo("Updated desc");
        assertThat(updated.status()).isEqualTo(CaseStatus.OPEN);

        CaseResponse closed = service.update(openCase.getId(),
                new UpdateCaseRequest("Updated title", "Final desc", CaseStatus.CLOSED));
        assertThat(closed.status()).isEqualTo(CaseStatus.CLOSED);
    }

    @Test
    void anyUpdateToClosedCaseReturnsConflict() {
        CaseRepository cases = mock(CaseRepository.class);
        UserRepository users = mock(UserRepository.class);
        InvestigationCase closed = InvestigationCase.create("Closed case", null,
                User.create("investigator", "hash", Role.INVESTIGATOR));
        closed.update("Closed case", null, CaseStatus.CLOSED);
        when(cases.findById(any(UUID.class))).thenReturn(Optional.of(closed));
        CaseService service = new CaseService(cases, users);

        assertThatThrownBy(() -> service.update(closed.getId(),
                new UpdateCaseRequest("Changed title", null, CaseStatus.CLOSED)))
                .isInstanceOf(ApiException.class)
                .hasMessage("A CLOSED case cannot be changed");
        verify(cases, never()).save(any(InvestigationCase.class));
    }
}
