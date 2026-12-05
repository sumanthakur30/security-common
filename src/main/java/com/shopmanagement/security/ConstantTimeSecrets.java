package com.shopmanagement.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Constant-time string comparison for shared secrets (API keys).
 * Prefer this over {@link String#equals(Object)} to reduce timing side-channels.
 */
final class ConstantTimeSecrets {

    private ConstantTimeSecrets() {
    }

    static boolean equals(String expected, String provided) {
        if (expected == null || provided == null) {
            return false;
        }
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                provided.getBytes(StandardCharsets.UTF_8));
    }
}
