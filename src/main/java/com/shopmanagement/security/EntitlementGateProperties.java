package com.shopmanagement.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "security.entitlement-gate")
public class EntitlementGateProperties {

    /**
     * When false, {@link RemoteEntitlementGateClient} allows all modules/features (local dev).
     */
    private boolean enforce = false;

    private String shopServiceBaseUrl = "";

    private String internalApiKey = "";

    private boolean cacheEnabled = true;

    private long cacheTtlSeconds = 60;

    private long cacheMaxSize = 2000;

    private int connectTimeoutMs = 2000;

    private int readTimeoutMs = 3000;

    public boolean isEnforce() {
        return enforce;
    }

    public void setEnforce(boolean enforce) {
        this.enforce = enforce;
    }

    public String getShopServiceBaseUrl() {
        return shopServiceBaseUrl;
    }

    public void setShopServiceBaseUrl(String shopServiceBaseUrl) {
        this.shopServiceBaseUrl = shopServiceBaseUrl == null ? "" : shopServiceBaseUrl.trim();
    }

    public String getInternalApiKey() {
        return internalApiKey;
    }

    public void setInternalApiKey(String internalApiKey) {
        this.internalApiKey = internalApiKey == null ? "" : internalApiKey.trim();
    }

    public boolean isCacheEnabled() {
        return cacheEnabled;
    }

    public void setCacheEnabled(boolean cacheEnabled) {
        this.cacheEnabled = cacheEnabled;
    }

    public long getCacheTtlSeconds() {
        return cacheTtlSeconds;
    }

    public void setCacheTtlSeconds(long cacheTtlSeconds) {
        this.cacheTtlSeconds = cacheTtlSeconds;
    }

    public long getCacheMaxSize() {
        return cacheMaxSize;
    }

    public void setCacheMaxSize(long cacheMaxSize) {
        this.cacheMaxSize = cacheMaxSize;
    }

    public int getConnectTimeoutMs() {
        return connectTimeoutMs;
    }

    public void setConnectTimeoutMs(int connectTimeoutMs) {
        this.connectTimeoutMs = connectTimeoutMs;
    }

    public int getReadTimeoutMs() {
        return readTimeoutMs;
    }

    public void setReadTimeoutMs(int readTimeoutMs) {
        this.readTimeoutMs = readTimeoutMs;
    }
}
