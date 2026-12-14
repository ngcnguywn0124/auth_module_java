package com.base.demo_auth_module.common.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

public class StrongPasswordValidator implements ConstraintValidator<StrongPassword, CharSequence> {
    @Override
    public boolean isValid(CharSequence password, ConstraintValidatorContext context) {
        if (password == null) return true;
        boolean upper = false;
        boolean lower = false;
        boolean digit = false;
        boolean special = false;
        for (int offset = 0; offset < password.length();) {
            int codePoint = Character.codePointAt(password, offset);
            offset += Character.charCount(codePoint);
            upper |= Character.isUpperCase(codePoint);
            lower |= Character.isLowerCase(codePoint);
            digit |= Character.isDigit(codePoint);
            special |= !Character.isLetterOrDigit(codePoint) && !Character.isWhitespace(codePoint)
                    && !Character.isISOControl(codePoint);
        }
        return upper && lower && digit && special;
    }
}
