package com.cantalay.authgateway.domain;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Profile name update. {@code lastName} is optional: apps that keep a single display name (ToDoGi "Can T.") send it as
 * {@code firstName} and leave the last name empty, so account emails greet the user with the name they chose in the
 * app. A missing last name clears it.
 */
public record UpdateProfileRequest(
        @NotBlank @Size(max = 255) String firstName,
        @Size(max = 255) String lastName
) {
    public String lastNameOrEmpty() {
        return lastName == null ? "" : lastName.strip();
    }
}
