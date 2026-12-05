package com.shopmanagement.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class GatewayAccessFilterTest {

    @Test
    void allowsRequestWhenGatewayEnforceDisabled() throws Exception {
        GatewayAccessFilter filter = new GatewayAccessFilter(props(false, "internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/shops");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean continued = new AtomicBoolean(false);

        filter.doFilter(request, response, (req, res) -> continued.set(true));

        assertTrue(continued.get());
        assertEquals(200, response.getStatus());
    }

    @Test
    void blocksDirectAccessWithoutGatewayOrInternalKey() throws Exception {
        GatewayAccessFilter filter = new GatewayAccessFilter(props(true, "internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/shops");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(403, response.getStatus());
        assertTrue(response.getContentAsString().contains("Direct service access is blocked"));
    }

    @Test
    void allowsMatchingInternalApiKeyWithConstantTimeCompare() throws Exception {
        GatewayAccessFilter filter = new GatewayAccessFilter(props(true, "internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/shops");
        request.addHeader(SecurityHeaderNames.INTERNAL_API_KEY, "internal-secret");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean continued = new AtomicBoolean(false);

        filter.doFilter(request, response, (req, res) -> continued.set(true));

        assertTrue(continued.get());
        assertEquals(200, response.getStatus());
    }

    @Test
    void rejectsMismatchedInternalApiKey() throws Exception {
        GatewayAccessFilter filter = new GatewayAccessFilter(props(true, "internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/shops");
        request.addHeader(SecurityHeaderNames.INTERNAL_API_KEY, "wrong-secret");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(403, response.getStatus());
    }

    @Test
    void rejectsPrefixOfExpectedInternalApiKey() throws Exception {
        GatewayAccessFilter filter = new GatewayAccessFilter(props(true, "internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/shops");
        request.addHeader(SecurityHeaderNames.INTERNAL_API_KEY, "internal-secre");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(403, response.getStatus());
    }

    @Test
    void blankConfiguredInternalKeyDoesNotTrustAnyProvidedKey() throws Exception {
        GatewayAccessFilter filter = new GatewayAccessFilter(props(true, "  "));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/shops");
        request.addHeader(SecurityHeaderNames.INTERNAL_API_KEY, "anything");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(403, response.getStatus());
    }

    @Test
    void allowsGatewayVerifiedHeader() throws Exception {
        GatewayAccessFilter filter = new GatewayAccessFilter(props(true, "internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/shops");
        request.addHeader(SecurityHeaderNames.GATEWAY_VERIFIED, "1");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean continued = new AtomicBoolean(false);

        filter.doFilter(request, response, (req, res) -> continued.set(true));

        assertTrue(continued.get());
        assertEquals(200, response.getStatus());
    }

    private static JwtSecurityProperties props(boolean gatewayEnforce, String internalApiKey) {
        JwtSecurityProperties properties = new JwtSecurityProperties();
        properties.setGatewayEnforce(gatewayEnforce);
        properties.setInternalApiKey(internalApiKey);
        properties.setEnforce(false);
        return properties;
    }
}
