package com.shopmanagement.security;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Shared CSV ↔ list resolution for auth (JWT SoT) and account (admin UX SoT).
 * Blank CSV falls back to {@link PermissionCatalog#defaultsForRole(String)}.
 */
public final class PermissionCsv {

    private PermissionCsv() {
    }

    /**
     * Resolve stored CSV (or null/blank) into a normalized permission list for the given role.
     */
    public static List<String> resolve(String csv, String role) {
        if (csv == null || csv.isBlank()) {
            return PermissionCatalog.defaultsForRole(role);
        }
        List<String> raw = Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(s -> s.toUpperCase(Locale.ROOT))
                .collect(Collectors.toList());
        return PermissionCatalog.normalize(raw);
    }

    /**
     * Business-type-aware resolution:
     * <ul>
     *   <li>Non-School tenants: blank CSV resolves to {@link PermissionCatalog#defaultsForRole(String, String)}
     *       (no School permissions added to Shop/Retail/Pharmacy/Clinic tokens).</li>
     *   <li>School/College tenants: blank CSV resolves to School-aware role defaults; for {@code SHOP_OWNER}
     *       or {@code SCHOOL_ADMIN}/{@code PRINCIPAL} with legacy Shop-only CSVs, additive School permissions
     *       are merged cleanly without altering Shop permissions.</li>
     * </ul>
     */
    public static List<String> resolve(String csv, String role, String businessType) {
        if (csv == null || csv.isBlank()) {
            return PermissionCatalog.defaultsForRole(role, businessType);
        }
        List<String> resolved = resolve(csv, role);
        if (!PermissionCatalog.isSchoolBusinessType(businessType)) {
            return resolved;
        }
        String normalizedRole = role == null ? "" : role.trim().toUpperCase(Locale.ROOT);
        if ("SHOP_OWNER".equals(normalizedRole)
                || "SCHOOL_ADMIN".equals(normalizedRole)
                || "ADMIN".equals(normalizedRole)
                || "PRINCIPAL".equals(normalizedRole)
                || "VICE_PRINCIPAL".equals(normalizedRole)) {
            Set<String> merged = new LinkedHashSet<>(resolved);
            merged.addAll(PermissionCatalog.SCHOOL_PERMISSIONS);
            return List.copyOf(merged);
        }
        return resolved;
    }

    /** Serialize a normalized list to CSV (null if empty). */
    public static String serialize(List<String> permissions) {
        List<String> normalized = PermissionCatalog.normalize(permissions);
        if (normalized.isEmpty()) {
            return null;
        }
        return String.join(",", normalized);
    }

    /** Compare two permission lists ignoring order. */
    public static boolean sameSet(List<String> a, List<String> b) {
        if (a == null && b == null) {
            return true;
        }
        if (a == null || b == null) {
            return false;
        }
        return PermissionCatalog.normalize(a).equals(PermissionCatalog.normalize(b));
    }
}
