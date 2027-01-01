package com.shopmanagement.security;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Single source of truth for staff permission catalog and role defaults.
 * Consumed by auth-service (JWT enforcement SoT) and account-service (admin UX + write-through).
 * UI {@code staff-permissions.ts} must stay in sync with {@link #ALL}.
 */
public final class PermissionCatalog {

    public static final List<String> SHOP_PERMISSIONS = List.of(
            "MANAGE_PRODUCTS",
            "MANAGE_ORDERS",
            "MANAGE_STOCKS",
            "MANAGE_CUSTOMERS",
            "MANAGE_STAFF",
            "MANAGE_CONSULTATIONS",
            "VIEW_DOCTOR_DASHBOARD",
            "WRITE_PRESCRIPTION",
            "MANAGE_APPOINTMENTS",
            "MANAGE_QUEUE",
            "MANAGE_DOCTORS",
            "VIEW_PATIENT_HISTORY",
            "MANAGE_LAB_ORDERS",
            "MANAGE_LAB_RESULTS",
            /** Pathologist / senior tech: e-sign and release lab reports. */
            "RELEASE_LAB_REPORTS",
            /** Analyzer registry + channel map + import console. */
            "MANAGE_LAB_INSTRUMENTS",
            /** IQC lots, Westgard runs, lockouts, reagent rules, CC settlement. */
            "MANAGE_LAB_QC",
            /** CC / franchise nodes + home collection GPS routes. */
            "MANAGE_LAB_NETWORK",
            /** Microbiology cultures/AST + histopathology workflow. */
            "MANAGE_LAB_SPECIALTY",
            /** AI draft assist, FHIR export, ABHA patient links. */
            "MANAGE_LAB_ECOSYSTEM",
            "DISPENSE_MEDICINES",
            "IMPORT_PRODUCTS",
            "EXPORT_PRODUCTS",
            "SUBMIT_FEEDBACK",
            "PROCUREMENT_VIEW",
            "PROCUREMENT_RECEIVE",
            "PROCUREMENT_APPROVE",
            "PROCUREMENT_FINANCE",
            /**
             * Additive MFG desk grant (shop-management Phase 2 / staff-permissions.ts).
             * Catalogued so normalize() accepts JWT claims; does not replace PROCUREMENT_VIEW on purchases.
             * Not in employee/accountant defaults — owners get it via SHOP_PERMISSIONS / ALL.
             */
            "MANUFACTURING_OPERATE",
            "MANAGE_FINANCE",
            "MANAGE_GST",
            /**
             * Shop registry write for non-owner staff (shop-service ShopRegistryAuthorization).
             * Owners and SUPER_ADMIN do not need this grant.
             */
            "MANAGE_SHOPS",
            /**
             * Clinic fee-override / clinic settings gates (order-service EncounterService).
             * Catalogued so normalize() can assign it; not in employee defaults.
             */
            "MANAGE_CLINIC_SETTINGS",
            "BILL_VIEW",
            "BILL_CREATE",
            "BILL_EDIT",
            "BILL_DELETE",
            "PRODUCT_VIEW_PURCHASE_RATE",
            "PRODUCT_EDIT_PURCHASE_RATE",
            "MARKETPLACE_VIEW",
            "MARKETPLACE_MANAGE",
            "MARKETPLACE_CONNECT",
            "MARKETPLACE_SYNC",
            "MARKETPLACE_ORDER_VIEW",
            "MARKETPLACE_ORDER_MANAGE",
            "MARKETPLACE_PRODUCT_MAPPING",
            "MARKETPLACE_INVENTORY_SYNC",
            "MARKETPLACE_PRICE_SYNC",
            "MARKETPLACE_SETTLEMENT_VIEW");

    /** Strictly additive School / College ERP permissions; never emitted for non-School tenants by default. */
    public static final List<String> SCHOOL_PERMISSIONS = List.of(
            "MANAGE_INSTITUTION_SETTINGS",
            "MANAGE_STUDENTS",
            "MANAGE_ADMISSIONS",
            "MANAGE_FEES",
            "MANAGE_ATTENDANCE",
            "MANAGE_EXAMS",
            "MANAGE_ACADEMICS",
            "MANAGE_STAFF_HR",
            "MANAGE_COMMUNICATION",
            "MANAGE_CAMPUS_MODULES",
            "VIEW_REPORTS",
            "APPROVE_WORKFLOWS",
            "MANAGE_CUSTOM_FIELDS_FORMS",
            "MARK_ATTENDANCE",
            "ENTER_MARKS",
            "PUBLISH_RESULTS",
            "COLLECT_FEE",
            "MANAGE_FEE_STRUCTURES",
            "APPROVE_CONCESSION",
            "MANAGE_PAYROLL",
            "EXPORT_SENSITIVE_DATA");

    /** Hotel Management permissions. Assigned only through HOTEL role templates. */
    public static final List<String> HOTEL_PERMISSIONS = List.of(
            "MANAGE_HOTEL_PROPERTY",
            "MANAGE_HOTEL_INVENTORY",
            "MANAGE_HOTEL_RATES",
            "MANAGE_HOTEL_RESERVATIONS",
            "MANAGE_HOTEL_FRONT_DESK",
            "MANAGE_HOTEL_GUESTS",
            "MANAGE_HOTEL_HOUSEKEEPING",
            "MANAGE_HOTEL_BILLING",
            "MANAGE_HOTEL_RESTAURANT",
            "VIEW_HOTEL_REPORTS");

    public static final List<String> ALL = concatLists(concatLists(SHOP_PERMISSIONS, SCHOOL_PERMISSIONS), HOTEL_PERMISSIONS);

    private static final Set<String> ALL_SET = Set.copyOf(ALL);
    private static final Set<String> SCHOOL_PERMISSION_SET = Set.copyOf(SCHOOL_PERMISSIONS);

    private static final Set<String> SCHOOL_ROLES = Set.of(
            "SCHOOL_ADMIN",
            "ADMIN",
            "PRINCIPAL",
            "VICE_PRINCIPAL",
            "RECEPTIONIST",
            "RECEPTION",
            "ACCOUNTANT",
            "TEACHER",
            "CLASS_TEACHER",
            "LIBRARIAN",
            "HOSTEL_WARDEN",
            "TRANSPORT_MANAGER",
            "PARENT",
            "GUARDIAN",
            "STUDENT");

    private static final Set<String> SCHOOL_BUSINESS_TYPES = Set.of(
            "SCHOOL",
            "EDUCATION",
            "ACADEMY",
            "COLLEGE",
            "UNIVERSITY",
            "INSTITUTION");

    private static final List<String> EMPLOYEE_DEFAULTS = List.of(
            "MANAGE_ORDERS",
            "MANAGE_CUSTOMERS");

    private static final List<String> TRADE_PHARMACIST_DEFAULTS = List.of(
            "DISPENSE_MEDICINES",
            "MANAGE_ORDERS",
            "MANAGE_CUSTOMERS",
            "MANAGE_STOCKS");

    /** Aligns with UI accountant preset: finance + GST + procurement view/finance + orders/customers. */
    private static final List<String> TRADE_ACCOUNTANT_DEFAULTS = List.of(
            "PROCUREMENT_VIEW",
            "PROCUREMENT_FINANCE",
            "MANAGE_ORDERS",
            "MANAGE_CUSTOMERS",
            "MANAGE_FINANCE",
            "MANAGE_GST");

    private static final List<String> SCHOOL_ADMIN_DEFAULTS = concatLists(
            SCHOOL_PERMISSIONS,
            List.of("MANAGE_STAFF", "MANAGE_FINANCE", "MANAGE_CUSTOMERS", "MANAGE_ORDERS"));

    private static final List<String> SCHOOL_RECEPTIONIST_DEFAULTS = List.of(
            "MANAGE_ADMISSIONS",
            "MANAGE_STUDENTS",
            "MANAGE_ATTENDANCE",
            "MARK_ATTENDANCE",
            "MANAGE_COMMUNICATION",
            "MANAGE_CAMPUS_MODULES",
            "COLLECT_FEE",
            "VIEW_REPORTS",
            "MANAGE_CUSTOMERS",
            "MANAGE_ORDERS");

    private static final List<String> SCHOOL_ACCOUNTANT_DEFAULTS = List.of(
            "MANAGE_FEES",
            "COLLECT_FEE",
            "MANAGE_FEE_STRUCTURES",
            "APPROVE_CONCESSION",
            "MANAGE_PAYROLL",
            "MANAGE_STAFF_HR",
            "VIEW_REPORTS",
            "APPROVE_WORKFLOWS",
            "EXPORT_SENSITIVE_DATA",
            "MANAGE_FINANCE",
            "MANAGE_GST",
            "PROCUREMENT_VIEW",
            "PROCUREMENT_FINANCE",
            "MANAGE_CUSTOMERS");

    private static final List<String> SCHOOL_TEACHER_DEFAULTS = List.of(
            "MANAGE_STUDENTS",
            "MANAGE_ATTENDANCE",
            "MARK_ATTENDANCE",
            "MANAGE_EXAMS",
            "ENTER_MARKS",
            "MANAGE_ACADEMICS",
            "MANAGE_COMMUNICATION",
            "VIEW_REPORTS");

    private static final List<String> SCHOOL_LIBRARIAN_DEFAULTS = List.of(
            "MANAGE_CAMPUS_MODULES",
            "MANAGE_STUDENTS",
            "VIEW_REPORTS");

    private static final List<String> SCHOOL_WARDEN_DEFAULTS = List.of(
            "MANAGE_CAMPUS_MODULES",
            "MANAGE_STUDENTS",
            "MANAGE_ATTENDANCE",
            "MARK_ATTENDANCE",
            "VIEW_REPORTS");

    private static final List<String> SCHOOL_TRANSPORT_DEFAULTS = List.of(
            "MANAGE_CAMPUS_MODULES",
            "MANAGE_STUDENTS",
            "VIEW_REPORTS");

    private static final List<String> SCHOOL_PORTAL_DEFAULTS = List.of(
            "VIEW_REPORTS");

    private PermissionCatalog() {
    }

    private static List<String> concatLists(List<String> first, List<String> second) {
        List<String> combined = new ArrayList<>(first.size() + second.size());
        combined.addAll(first);
        combined.addAll(second);
        return List.copyOf(combined);
    }

    public static boolean isKnown(String permission) {
        if (permission == null || permission.isBlank()) {
            return false;
        }
        return ALL_SET.contains(permission.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isSchoolPermission(String permission) {
        if (permission == null || permission.isBlank()) {
            return false;
        }
        return SCHOOL_PERMISSION_SET.contains(permission.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isSchoolRole(String role) {
        if (role == null || role.isBlank()) {
            return false;
        }
        return SCHOOL_ROLES.contains(role.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isSchoolBusinessType(String businessType) {
        if (businessType == null || businessType.isBlank()) {
            return false;
        }
        return SCHOOL_BUSINESS_TYPES.contains(businessType.trim().toUpperCase(Locale.ROOT));
    }

    public static boolean isHotelBusinessType(String businessType) {
        if (businessType == null || businessType.isBlank()) {
            return false;
        }
        String normalized = businessType.trim().toUpperCase(Locale.ROOT);
        return "HOTEL".equals(normalized) || "HOTEL_MANAGEMENT".equals(normalized);
    }

    public static List<String> defaultsForRole(String role) {
        String normalizedRole = role == null ? "" : role.trim().toUpperCase(Locale.ROOT);
        return switch (normalizedRole) {
            case "SUPER_ADMIN", "SHOP_OWNER" -> ALL;
            case "TRADE_PHARMACIST" -> TRADE_PHARMACIST_DEFAULTS;
            case "TRADE_ACCOUNTANT" -> TRADE_ACCOUNTANT_DEFAULTS;
            case "SHOP_EMPLOYEE", "FIELD_FORCE_PROMOTER", "FIELD_FORCE_SALESMAN" -> EMPLOYEE_DEFAULTS;
            case "SCHOOL_ADMIN", "ADMIN", "PRINCIPAL", "VICE_PRINCIPAL" -> SCHOOL_ADMIN_DEFAULTS;
            case "RECEPTIONIST", "RECEPTION" -> SCHOOL_RECEPTIONIST_DEFAULTS;
            case "ACCOUNTANT" -> SCHOOL_ACCOUNTANT_DEFAULTS;
            case "TEACHER", "CLASS_TEACHER" -> SCHOOL_TEACHER_DEFAULTS;
            case "LIBRARIAN" -> SCHOOL_LIBRARIAN_DEFAULTS;
            case "HOSTEL_WARDEN" -> SCHOOL_WARDEN_DEFAULTS;
            case "TRANSPORT_MANAGER" -> SCHOOL_TRANSPORT_DEFAULTS;
            case "PARENT", "GUARDIAN", "STUDENT" -> SCHOOL_PORTAL_DEFAULTS;
            default -> List.of();
        };
    }

    /**
     * Business-type-aware defaults: non-School {@code SHOP_OWNER}/{@code SUPER_ADMIN} tenants receive
     * {@link #SHOP_PERMISSIONS} only so Shop/Retail/Pharmacy/Clinic JWT claims remain 100% unchanged.
     */
    public static List<String> defaultsForRole(String role, String businessType) {
        String normalizedRole = role == null ? "" : role.trim().toUpperCase(Locale.ROOT);
        if ("SUPER_ADMIN".equals(normalizedRole) || "SHOP_OWNER".equals(normalizedRole)) {
            if (isSchoolBusinessType(businessType)) {
                return ALL;
            }
            if (isHotelBusinessType(businessType)) {
                return concatLists(SHOP_PERMISSIONS, HOTEL_PERMISSIONS);
            }
            return SHOP_PERMISSIONS;
        }
        return defaultsForRole(role);
    }

    /**
     * Dedupes and uppercases; throws {@link IllegalArgumentException} for unknown permissions.
     */
    public static List<String> normalize(List<String> permissions) {
        if (permissions == null) {
            return List.of();
        }
        Set<String> normalized = new LinkedHashSet<>();
        for (String permission : permissions) {
            if (permission == null || permission.isBlank()) {
                continue;
            }
            String upper = permission.trim().toUpperCase(Locale.ROOT);
            if (!ALL_SET.contains(upper)) {
                throw new IllegalArgumentException("Unsupported permission: " + permission);
            }
            normalized.add(upper);
        }
        return List.copyOf(normalized);
    }

    /** Mutable copy for account-service callers that historically used ArrayList. */
    public static List<String> normalizeMutable(List<String> permissions) {
        return new ArrayList<>(normalize(permissions));
    }
}
