package com.shopmanagement.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class JwtAuthenticationFilterInternalKeyTest {

    @Test
    void trustedInternalKeyBypassesJwtRequirement() throws Exception {
        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(props("internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/protected");
        request.addHeader(SecurityHeaderNames.INTERNAL_API_KEY, "internal-secret");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean continued = new AtomicBoolean(false);

        filter.doFilter(request, response, (req, res) -> continued.set(true));

        assertTrue(continued.get());
        assertEquals(200, response.getStatus());
    }

    @Test
    void mismatchedInternalKeyStillRequiresJwt() throws Exception {
        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(props("internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/protected");
        request.addHeader(SecurityHeaderNames.INTERNAL_API_KEY, "wrong-secret");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(401, response.getStatus());
    }

    @Test
    void nullInternalKeyHeaderDoesNotBypassJwt() throws Exception {
        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(props("internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/protected");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(401, response.getStatus());
    }

    @Test
    void prefixOfExpectedInternalKeyDoesNotBypassJwt() throws Exception {
        JwtAuthenticationFilter filter = new JwtAuthenticationFilter(props("internal-secret"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/protected");
        request.addHeader(SecurityHeaderNames.INTERNAL_API_KEY, "internal-secre");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(401, response.getStatus());
    }

    private static JwtSecurityProperties props(String internalApiKey) {
        JwtSecurityProperties properties = new JwtSecurityProperties();
        properties.setEnforce(true);
        properties.setSecret("01234567890123456789012345678901");
        properties.setInternalApiKey(internalApiKey);
        properties.setGatewayEnforce(false);
        return properties;
    }
}
