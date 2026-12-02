package com.shopmanagement.security;

import java.time.Duration;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;
import com.shopmanagement.platform.common.FeatureCode;
import com.shopmanagement.platform.common.ModuleCode;

/** HTTP entitlement lookup against shop-service internal API with bounded Caffeine cache. */
public class RemoteEntitlementGateClient implements EntitlementGate {

    private static final Logger log = LoggerFactory.getLogger(RemoteEntitlementGateClient.class);

    private static final String MODULE_PATH = "/api/v1/internal/features/shops/{shopId}/modules/enabled?code={code}";
    private static final String FEATURE_PATH = "/api/v1/internal/features/shops/{shopId}/enabled?code={code}";

    private final RestClient restClient;
    private final EntitlementGateProperties properties;
    private final Cache<String, Boolean> cache;

    public RemoteEntitlementGateClient(RestClient.Builder restClientBuilder, EntitlementGateProperties properties) {
        this(restClientBuilder, properties, Ticker.systemTicker());
    }

    RemoteEntitlementGateClient(RestClient.Builder restClientBuilder, EntitlementGateProperties properties, Ticker ticker) {
        this.properties = properties;
        this.restClient = restClientBuilder.build();
        if (properties.isCacheEnabled() && properties.getCacheTtlSeconds() > 0 && properties.getCacheMaxSize() > 0) {
            this.cache = Caffeine.newBuilder()
                    .maximumSize(properties.getCacheMaxSize())
                    .expireAfterWrite(Duration.ofSeconds(properties.getCacheTtlSeconds()))
                    .ticker(ticker)
                    .build();
        } else {
            this.cache = null;
        }
    }

    @Override
    public boolean isModuleEnabled(String shopId, ModuleCode module) {
        if (!properties.isEnforce()) {
            return true;
        }
        String normalizedShopId = normalizeShopId(shopId);
        if (normalizedShopId.isEmpty() || module == null) {
            return false;
        }
        return getOrFetch("module:" + normalizedShopId + ":" + module.name(), MODULE_PATH, normalizedShopId, module.name());
    }

    @Override
    public boolean isFeatureEnabled(String shopId, FeatureCode feature) {
        if (!properties.isEnforce()) {
            return true;
        }
        String normalizedShopId = normalizeShopId(shopId);
        if (normalizedShopId.isEmpty() || feature == null) {
            return false;
        }
        return getOrFetch("feature:" + normalizedShopId + ":" + feature.name(), FEATURE_PATH, normalizedShopId, feature.name());
    }

    public void evictShop(String shopId) {
        if (cache == null) {
            return;
        }
        String normalizedShopId = normalizeShopId(shopId);
        if (normalizedShopId.isEmpty()) {
            return;
        }
        String modulePrefix = "module:" + normalizedShopId + ":";
        String featurePrefix = "feature:" + normalizedShopId + ":";
        cache.asMap().keySet().removeIf(k -> k.startsWith(modulePrefix) || k.startsWith(featurePrefix));
    }

    public void evictAll() {
        if (cache != null) {
            cache.invalidateAll();
        }
    }

    private boolean getOrFetch(String cacheKey, String pathTemplate, String shopId, String code) {
        if (cache == null) {
            return Boolean.TRUE.equals(fetchEnabled(pathTemplate, shopId, code));
        }
        Boolean cached = cache.getIfPresent(cacheKey);
        if (cached != null) {
            return cached;
        }
        // Only cache definite HTTP responses; transient failures fail closed without poisoning the TTL window.
        Boolean fetched = fetchEnabled(pathTemplate, shopId, code);
        if (fetched != null) {
            cache.put(cacheKey, fetched);
            return fetched;
        }
        return false;
    }

    private Boolean fetchEnabled(String pathTemplate, String shopId, String code) {
        if (properties.getShopServiceBaseUrl().isBlank()) {
            log.warn("Entitlement gate enforced but security.entitlement-gate.shop-service-base-url is blank");
            return null;
        }
        try {
            Boolean enabled = restClient.get()
                    .uri(properties.getShopServiceBaseUrl() + pathTemplate, shopId, code)
                    .header(SecurityHeaderNames.INTERNAL_API_KEY, properties.getInternalApiKey())
                    .retrieve()
                    .body(Boolean.class);
            return Boolean.TRUE.equals(enabled);
        } catch (RestClientException ex) {
            log.warn("Entitlement lookup failed shopId={} code={}: {}", shopId, code, ex.getMessage());
            return null;
        }
    }

    private static String normalizeShopId(String shopId) {
        return shopId == null ? "" : shopId.trim();
    }
}
