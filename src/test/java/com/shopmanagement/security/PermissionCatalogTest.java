package com.shopmanagement.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

class PermissionCatalogTest {

    @Test
    void tradeAccountantIncludesFinanceAndGst() {
        List<String> perms = PermissionCatalog.defaultsForRole("TRADE_ACCOUNTANT");
        assertTrue(perms.contains("MANAGE_FINANCE"));
        assertTrue(perms.contains("MANAGE_GST"));
        assertTrue(perms.contains("PROCUREMENT_FINANCE"));
        assertTrue(perms.stream().noneMatch(PermissionCatalog::isSchoolPermission));
    }

    @Test
    void normalizeRejectsUnknown() {
        IllegalArgumentException ex = assertThrows(
                IllegalArgumentException.class,
                () -> PermissionCatalog.normalize(List.of("MANAGE_ORDERS", "NOT_A_REAL_PERM")));
        assertTrue(ex.getMessage().contains("Unsupported permission"));
    }

    @Test
    void ownerGetsFullCatalog() {
        assertEquals(PermissionCatalog.ALL.size(), PermissionCatalog.defaultsForRole("SHOP_OWNER").size());
        assertTrue(PermissionCatalog.ALL.contains("BILL_DELETE"));
        assertTrue(PermissionCatalog.ALL.contains("PRODUCT_VIEW_PURCHASE_RATE"));
        assertTrue(PermissionCatalog.ALL.contains("MARKETPLACE_VIEW"));
        assertTrue(PermissionCatalog.defaultsForRole("SHOP_EMPLOYEE").contains("MANAGE_ORDERS"));
        assertTrue(!PermissionCatalog.defaultsForRole("SHOP_EMPLOYEE").contains("MARKETPLACE_CONNECT"));
    }

    @Test
    void shopRolesRemainUnchangedAndExcludeSchoolPermissions() {
        assertEquals(
                PermissionCatalog.SHOP_PERMISSIONS,
                PermissionCatalog.defaultsForRole("SHOP_OWNER", "RETAIL"));
        assertEquals(
                PermissionCatalog.SHOP_PERMISSIONS,
                PermissionCatalog.defaultsForRole("SHOP_OWNER", null));
        assertEquals(
                List.of("MANAGE_ORDERS", "MANAGE_CUSTOMERS"),
                PermissionCatalog.defaultsForRole("SHOP_EMPLOYEE"));
        assertEquals(
                List.of("DISPENSE_MEDICINES", "MANAGE_ORDERS", "MANAGE_CUSTOMERS", "MANAGE_STOCKS"),
                PermissionCatalog.defaultsForRole("TRADE_PHARMACIST"));
        assertEquals(
                List.of("MANAGE_ORDERS", "MANAGE_CUSTOMERS"),
                PermissionCatalog.defaultsForRole("FIELD_FORCE_PROMOTER"));
        assertTrue(
                PermissionCatalog.defaultsForRole("SHOP_EMPLOYEE").stream()
                        .noneMatch(PermissionCatalog::isSchoolPermission));
        assertTrue(
                PermissionCatalog.defaultsForRole("TRADE_PHARMACIST").stream()
                        .noneMatch(PermissionCatalog::isSchoolPermission));
    }

    @Test
    void schoolRoleTemplatesResolveExpectedPermissions() {
        List<String> schoolAdmin = PermissionCatalog.defaultsForRole("SCHOOL_ADMIN");
        assertTrue(schoolAdmin.containsAll(List.of(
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
                "MANAGE_CUSTOM_FIELDS_FORMS")));

        List<String> principal = PermissionCatalog.defaultsForRole("PRINCIPAL");
        assertTrue(principal.containsAll(PermissionCatalog.SCHOOL_PERMISSIONS));

        List<String> receptionist = PermissionCatalog.defaultsForRole("RECEPTIONIST");
        assertTrue(receptionist.contains("MANAGE_ADMISSIONS"));
        assertTrue(receptionist.contains("MANAGE_STUDENTS"));
        assertTrue(receptionist.contains("COLLECT_FEE"));
        assertFalse(receptionist.contains("MANAGE_INSTITUTION_SETTINGS"));

        List<String> accountant = PermissionCatalog.defaultsForRole("ACCOUNTANT");
        assertTrue(accountant.contains("MANAGE_FEES"));
        assertTrue(accountant.contains("MANAGE_FEE_STRUCTURES"));
        assertTrue(accountant.contains("APPROVE_CONCESSION"));
        assertTrue(accountant.contains("MANAGE_PAYROLL"));
        assertFalse(accountant.contains("MANAGE_EXAMS"));

        List<String> teacher = PermissionCatalog.defaultsForRole("TEACHER");
        assertTrue(teacher.contains("MANAGE_ATTENDANCE"));
        assertTrue(teacher.contains("MARK_ATTENDANCE"));
        assertTrue(teacher.contains("ENTER_MARKS"));
        assertTrue(teacher.contains("MANAGE_ACADEMICS"));
        assertFalse(teacher.contains("MANAGE_FEES"));

        List<String> parent = PermissionCatalog.defaultsForRole("PARENT");
        List<String> student = PermissionCatalog.defaultsForRole("STUDENT");
        assertEquals(List.of("VIEW_REPORTS"), parent);
        assertEquals(List.of("VIEW_REPORTS"), student);
        assertTrue(parent.stream().noneMatch(p -> p.startsWith("MANAGE_")));
        assertTrue(student.stream().noneMatch(p -> p.startsWith("MANAGE_")));
    }

    @Test
    void permissionCsvResolveRespectsBusinessType() {
        List<String> retailOwner = PermissionCsv.resolve(null, "SHOP_OWNER", "RETAIL");
        assertEquals(PermissionCatalog.SHOP_PERMISSIONS, retailOwner);

        List<String> schoolOwnerFromLegacyCsv =
                PermissionCsv.resolve("MANAGE_ORDERS,MANAGE_CUSTOMERS", "SHOP_OWNER", "SCHOOL");
        assertTrue(schoolOwnerFromLegacyCsv.contains("MANAGE_ORDERS"));
        assertTrue(schoolOwnerFromLegacyCsv.contains("MANAGE_INSTITUTION_SETTINGS"));
        assertTrue(schoolOwnerFromLegacyCsv.contains("MANAGE_STUDENTS"));

        List<String> collegeTeacher = PermissionCsv.resolve(null, "TEACHER", "COLLEGE");
        assertTrue(collegeTeacher.contains("ENTER_MARKS"));
        assertTrue(collegeTeacher.contains("MARK_ATTENDANCE"));

        List<String> retailExplicit =
                PermissionCsv.resolve("MANAGE_ORDERS,MANAGE_FINANCE", "SHOP_EMPLOYEE", "RETAIL");
        assertEquals(List.of("MANAGE_ORDERS", "MANAGE_FINANCE"), retailExplicit);
    }

    @Test
    void normalizeAcceptsManageShopsAndClinicSettings() {
        List<String> perms = PermissionCatalog.normalize(List.of("MANAGE_SHOPS", "MANAGE_CLINIC_SETTINGS"));
        assertEquals(List.of("MANAGE_SHOPS", "MANAGE_CLINIC_SETTINGS"), perms);
        assertTrue(PermissionCatalog.ALL.contains("MANAGE_SHOPS"));
        assertTrue(PermissionCatalog.ALL.contains("MANAGE_CLINIC_SETTINGS"));
        assertTrue(!PermissionCatalog.defaultsForRole("SHOP_EMPLOYEE").contains("MANAGE_SHOPS"));
        assertTrue(!PermissionCatalog.defaultsForRole("SHOP_EMPLOYEE").contains("MANAGE_CLINIC_SETTINGS"));
    }

    @Test
    void manufacturingOperateIsCataloguedWithoutWeakeningProcurementView() {
        assertTrue(PermissionCatalog.ALL.contains("MANUFACTURING_OPERATE"));
        assertTrue(PermissionCatalog.SHOP_PERMISSIONS.contains("MANUFACTURING_OPERATE"));
        assertTrue(PermissionCatalog.SHOP_PERMISSIONS.contains("PROCUREMENT_VIEW"));
        assertTrue(PermissionCatalog.ALL.contains("PROCUREMENT_VIEW"));

        List<String> perms = PermissionCatalog.normalize(
                List.of("MANUFACTURING_OPERATE", "PROCUREMENT_VIEW"));
        assertEquals(List.of("MANUFACTURING_OPERATE", "PROCUREMENT_VIEW"), perms);

        assertTrue(PermissionCatalog.defaultsForRole("SHOP_OWNER", "RETAIL").contains("MANUFACTURING_OPERATE"));
        assertTrue(PermissionCatalog.defaultsForRole("SHOP_OWNER", "RETAIL").contains("PROCUREMENT_VIEW"));
        assertFalse(PermissionCatalog.defaultsForRole("SHOP_EMPLOYEE").contains("MANUFACTURING_OPERATE"));
        assertFalse(PermissionCatalog.defaultsForRole("TRADE_ACCOUNTANT").contains("MANUFACTURING_OPERATE"));
        assertTrue(PermissionCatalog.defaultsForRole("TRADE_ACCOUNTANT").contains("PROCUREMENT_VIEW"));
    }
}
