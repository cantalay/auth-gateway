package com.cantalay.authgateway.domain;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;

class UpdateProfileRequestTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    @Test
    void lastNameIsOptional() {
        assertThat(validator.validate(new UpdateProfileRequest("Can T.", null))).isEmpty();
        assertThat(validator.validate(new UpdateProfileRequest("Can T.", ""))).isEmpty();
        assertThat(new UpdateProfileRequest("Can T.", null).lastNameOrEmpty()).isEmpty();
        assertThat(new UpdateProfileRequest("Can", " Talay ").lastNameOrEmpty()).isEqualTo("Talay");
    }

    @Test
    void firstNameIsRequired() {
        assertThat(validator.validate(new UpdateProfileRequest(" ", "Talay"))).isNotEmpty();
        assertThat(validator.validate(new UpdateProfileRequest(null, null))).isNotEmpty();
    }
}
