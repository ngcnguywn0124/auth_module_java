package com.base.demo_auth_module.common.validation;

import com.base.demo_auth_module.modules.auth.dto.request.ChangePasswordRequest;
import com.base.demo_auth_module.modules.auth.dto.request.RegisterRequest;
import com.base.demo_auth_module.modules.auth.dto.request.ResetPasswordRequest;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StrongPasswordValidatorTest {
    private static Validator validator;
    private static jakarta.validation.ValidatorFactory factory;

    @BeforeAll
    static void setUp() {
        factory = Validation.buildDefaultValidatorFactory();
        validator = factory.getValidator();
    }

    @AfterAll
    static void tearDown() {
        factory.close();
    }

    @Test
    void acceptsPasswordWithUpperLowerNumberAndSymbol() {
        assertTrue(validator.validate(new RegisterRequest("person@example.test", "Correct-Horse9!", "Person")).isEmpty());
        assertTrue(validator.validate(new ChangePasswordRequest("OldPassword1!", "NewPassword2!")).isEmpty());
        assertTrue(validator.validate(new ResetPasswordRequest("person@example.test", "123456", "NewPassword2!")).isEmpty());
    }

    @Test
    void rejectsPasswordMissingAnyRequiredCharacterClass() {
        assertEquals(1, validator.validate(new RegisterRequest("person@example.test", "onlylowercase1!", "Person")).size());
        assertEquals(1, validator.validate(new RegisterRequest("person@example.test", "ONLYUPPERCASE1!", "Person")).size());
        assertEquals(1, validator.validate(new RegisterRequest("person@example.test", "NoDigitsOrSymbol", "Person")).size());
        assertEquals(1, validator.validate(new RegisterRequest("person@example.test", "NoSymbol12345", "Person")).size());
    }
}
