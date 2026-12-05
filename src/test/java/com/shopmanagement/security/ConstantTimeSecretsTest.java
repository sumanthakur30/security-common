package com.shopmanagement.security;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class ConstantTimeSecretsTest {

    @Test
    void equals_acceptsIdenticalUtf8Secrets() {
        assertTrue(ConstantTimeSecrets.equals("shared-secret", "shared-secret"));
    }

    @Test
    void equals_rejectsMismatch() {
        assertFalse(ConstantTimeSecrets.equals("shared-secret", "shared-secreX"));
    }

    @Test
    void equals_rejectsNullProvided() {
        assertFalse(ConstantTimeSecrets.equals("shared-secret", null));
    }

    @Test
    void equals_rejectsNullExpected() {
        assertFalse(ConstantTimeSecrets.equals(null, "shared-secret"));
    }

    @Test
    void equals_rejectsDifferentLength() {
        assertFalse(ConstantTimeSecrets.equals("shared-secret", "shared-secre"));
        assertFalse(ConstantTimeSecrets.equals("shared-secret", "shared-secret-extra"));
    }

    @Test
    void equals_comparesUtf8BytesNotCodeUnits() {
        // Same visual length in Java chars can still differ in UTF-8 byte length.
        assertFalse(ConstantTimeSecrets.equals("café", "cafe"));
        assertTrue(ConstantTimeSecrets.equals("café", "café"));
    }
}
