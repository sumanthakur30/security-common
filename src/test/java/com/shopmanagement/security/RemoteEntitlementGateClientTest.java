package com.shopmanagement.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import com.github.benmanes.caffeine.cache.Ticker;
import com.shopmanagement.platform.common.FeatureCode;
import com.shopmanagement.platform.common.ModuleCode;

class RemoteEntitlementGateClientTest {

    private static final String BASE_URL = "http://shop-service.internal";
    private static final String API_KEY = "test-internal-key";

    private EntitlementGateProperties enforcedProps(boolean cacheEnabled, long ttlSeconds) {
        EntitlementGateProperties props = new EntitlementGateProperties();
        props.setEnforce(true);
        props.setShopServiceBaseUrl(BASE_URL);
        props.setInternalApiKey(API_KEY);
        props.setCacheEnabled(cacheEnabled);
        props.setCacheTtlSeconds(ttlSeconds);
        props.setCacheMaxSize(2000);
        return props;
    }

    @Test
    void cachesModuleAndFeatureResponsesUntilTtlExpires() {
        RestClient.Builder builder = RestClient.builder();
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        AtomicLong nanos = new AtomicLong(0);
        Ticker ticker = nanos::get;

        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-1/modules/enabled?code=BILLING"))
                .andExpect(header(SecurityHeaderNames.INTERNAL_API_KEY, API_KEY))
                .andRespond(withSuccess("true", MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-1/enabled?code=WHATSAPP"))
                .andExpect(header(SecurityHeaderNames.INTERNAL_API_KEY, API_KEY))
                .andRespond(withSuccess("false", MediaType.APPLICATION_JSON));
        // Second round after TTL expiry
        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-1/modules/enabled?code=BILLING"))
                .andRespond(withSuccess("false", MediaType.APPLICATION_JSON));

        RemoteEntitlementGateClient client = new RemoteEntitlementGateClient(
                builder, enforcedProps(true, 60), ticker);

        assertTrue(client.isModuleEnabled("SHOP-1", ModuleCode.BILLING));
        assertTrue(client.isModuleEnabled("SHOP-1", ModuleCode.BILLING));
        assertTrue(client.isModuleEnabled("SHOP-1", ModuleCode.BILLING));

        assertFalse(client.isFeatureEnabled("SHOP-1", FeatureCode.WHATSAPP));
        assertFalse(client.isFeatureEnabled("SHOP-1", FeatureCode.WHATSAPP));

        nanos.addAndGet(Duration.ofSeconds(61).toNanos());
        assertFalse(client.isModuleEnabled("SHOP-1", ModuleCode.BILLING));

        server.verify();
    }

    @Test
    void doesNotCacheTransientServerErrorsAndFailsClosed() {
        RestClient.Builder builder = RestClient.builder();
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();

        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-1/modules/enabled?code=PRODUCTS"))
                .andRespond(withServerError());
        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-1/modules/enabled?code=PRODUCTS"))
                .andRespond(withSuccess("true", MediaType.APPLICATION_JSON));

        RemoteEntitlementGateClient client = new RemoteEntitlementGateClient(
                builder, enforcedProps(true, 60));

        assertFalse(client.isModuleEnabled("SHOP-1", ModuleCode.PRODUCTS));
        assertTrue(client.isModuleEnabled("SHOP-1", ModuleCode.PRODUCTS));
        // Now cached as true
        assertTrue(client.isModuleEnabled("SHOP-1", ModuleCode.PRODUCTS));

        server.verify();
    }

    @Test
    void bypassesCacheWhenDisabledForRollback() {
        RestClient.Builder builder = RestClient.builder();
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();

        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-1/modules/enabled?code=BILLING"))
                .andRespond(withSuccess("true", MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-1/modules/enabled?code=BILLING"))
                .andRespond(withSuccess("true", MediaType.APPLICATION_JSON));

        RemoteEntitlementGateClient client = new RemoteEntitlementGateClient(
                builder, enforcedProps(false, 60));

        assertTrue(client.isModuleEnabled("SHOP-1", ModuleCode.BILLING));
        assertTrue(client.isModuleEnabled("SHOP-1", ModuleCode.BILLING));

        server.verify();
    }

    @Test
    void evictShopOnlyInvalidatesTargetShopEntries() {
        RestClient.Builder builder = RestClient.builder();
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();

        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-1/modules/enabled?code=BILLING"))
                .andRespond(withSuccess("true", MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-2/modules/enabled?code=BILLING"))
                .andRespond(withSuccess("true", MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE_URL + "/api/v1/internal/features/shops/SHOP-1/modules/enabled?code=BILLING"))
                .andRespond(withSuccess("false", MediaType.APPLICATION_JSON));

        RemoteEntitlementGateClient client = new RemoteEntitlementGateClient(
                builder, enforcedProps(true, 60));

        assertTrue(client.isModuleEnabled("SHOP-1", ModuleCode.BILLING));
        assertTrue(client.isModuleEnabled("SHOP-2", ModuleCode.BILLING));

        client.evictShop("SHOP-1");

        assertFalse(client.isModuleEnabled("SHOP-1", ModuleCode.BILLING));
        assertTrue(client.isModuleEnabled("SHOP-2", ModuleCode.BILLING));

        server.verify();
    }

    @Test
    void skipsHttpWhenNotEnforced() {
        RestClient.Builder builder = RestClient.builder();
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        EntitlementGateProperties props = enforcedProps(true, 60);
        props.setEnforce(false);

        RemoteEntitlementGateClient client = new RemoteEntitlementGateClient(builder, props);
        assertTrue(client.isModuleEnabled("SHOP-1", ModuleCode.BILLING));
        assertTrue(client.isFeatureEnabled("SHOP-1", FeatureCode.WHATSAPP));
        server.verify();
    }

    @Test
    void loopbackHttpSmokeTest_measuresBeforeAndAfterCallCountAndLatency() throws Exception {
        AtomicInteger serverHits = new AtomicInteger();
        HttpServer httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        httpServer.createContext("/api/v1/internal/features/", exchange -> {
            serverHits.incrementAndGet();
            byte[] body = "true".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        httpServer.start();
        try {
            String baseUrl = "http://127.0.0.1:" + httpServer.getAddress().getPort();
            EntitlementGateProperties beforeProps = enforcedProps(false, 60);
            beforeProps.setShopServiceBaseUrl(baseUrl);
            RemoteEntitlementGateClient uncachedClient = new RemoteEntitlementGateClient(RestClient.builder(), beforeProps);

            // Warmup JIT/connection once
            assertTrue(uncachedClient.isModuleEnabled("SHOP-SMOKE", ModuleCode.BILLING));
            serverHits.set(0);

            int iterations = 50;
            long beforeStart = System.nanoTime();
            for (int i = 0; i < iterations; i++) {
                assertTrue(uncachedClient.isModuleEnabled("SHOP-SMOKE", ModuleCode.BILLING));
            }
            long beforeElapsedNs = System.nanoTime() - beforeStart;
            int beforeHttpCalls = serverHits.get();

            EntitlementGateProperties afterProps = enforcedProps(true, 60);
            afterProps.setShopServiceBaseUrl(baseUrl);
            RemoteEntitlementGateClient cachedClient = new RemoteEntitlementGateClient(RestClient.builder(), afterProps);
            serverHits.set(0);

            long afterStart = System.nanoTime();
            for (int i = 0; i < iterations; i++) {
                assertTrue(cachedClient.isModuleEnabled("SHOP-SMOKE", ModuleCode.BILLING));
            }
            long afterElapsedNs = System.nanoTime() - afterStart;
            int afterHttpCalls = serverHits.get();

            System.out.printf(
                    "SMOKE_METRIC component=RemoteEntitlementGateClient iterations=%d before_http=%d before_total_ms=%.2f after_http=%d after_total_ms=%.2f%n",
                    iterations, beforeHttpCalls, beforeElapsedNs / 1_000_000.0, afterHttpCalls, afterElapsedNs / 1_000_000.0);

            assertEquals(iterations, beforeHttpCalls);
            assertEquals(1, afterHttpCalls);
        } finally {
            httpServer.stop(0);
        }
    }
}
