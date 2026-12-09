package com.evidencechain.custody;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record RecordCustodyEventRequest(
        @NotNull CustodyAction action,
        @Size(max = 2000) String notes) {
}
