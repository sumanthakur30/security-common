package com.shopmanagement.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
    void normalizeAcceptsManageShopsAndClinicSettings() {
        List<String> perms = PermissionCatalog.normalize(List.of("MANAGE_SHOPS", "MANAGE_CLINIC_SETTINGS"));
        assertEquals(List.of("MANAGE_SHOPS", "MANAGE_CLINIC_SETTINGS"), perms);
        assertTrue(PermissionCatalog.ALL.contains("MANAGE_SHOPS"));
        assertTrue(PermissionCatalog.ALL.contains("MANAGE_CLINIC_SETTINGS"));
        assertTrue(!PermissionCatalog.defaultsForRole("SHOP_EMPLOYEE").contains("MANAGE_SHOPS"));
        assertTrue(!PermissionCatalog.defaultsForRole("SHOP_EMPLOYEE").contains("MANAGE_CLINIC_SETTINGS"));
    }
}
