package com.shopmanagement.security;

import java.time.Duration;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

@AutoConfiguration
@EnableConfigurationProperties({JwtSecurityProperties.class, EntitlementGateProperties.class})
public class JwtSecurityAutoConfiguration {

    @Bean
    JwtAuthenticationFilter jwtAuthenticationFilter(JwtSecurityProperties properties) {
        return new JwtAuthenticationFilter(properties);
    }

    @Bean
    GatewayAccessFilter gatewayAccessFilter(JwtSecurityProperties properties) {
        return new GatewayAccessFilter(properties);
    }

    @Bean
    ProductionSecretsValidator productionSecretsValidator(org.springframework.core.env.Environment environment) {
        return new ProductionSecretsValidator(environment);
    }

    @Bean
    @ConditionalOnMissingBean(EntitlementGate.class)
    EntitlementGate remoteEntitlementGate(
            RestClient.Builder restClientBuilder,
            EntitlementGateProperties entitlementProperties,
            JwtSecurityProperties jwtSecurityProperties) {
        if (entitlementProperties.getInternalApiKey().isBlank()) {
            entitlementProperties.setInternalApiKey(jwtSecurityProperties.getInternalApiKey());
        }
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        if (entitlementProperties.getConnectTimeoutMs() > 0) {
            requestFactory.setConnectTimeout(Duration.ofMillis(entitlementProperties.getConnectTimeoutMs()));
        }
        if (entitlementProperties.getReadTimeoutMs() > 0) {
            requestFactory.setReadTimeout(Duration.ofMillis(entitlementProperties.getReadTimeoutMs()));
        }
        return new RemoteEntitlementGateClient(
                restClientBuilder.clone().requestFactory(requestFactory),
                entitlementProperties);
    }

    @Bean
    ModuleFeatureGateAspect moduleFeatureGateAspect(EntitlementGate entitlementGate) {
        return new ModuleFeatureGateAspect(entitlementGate);
    }
}
