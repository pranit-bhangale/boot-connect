package com.boot.connect.client.internal;

import com.boot.connect.client.api.ClientCatalogPort;
import com.boot.connect.client.api.ClientRegistrationCommand;
import com.boot.connect.client.api.ClientRegistrationPort;
import com.boot.connect.shared.api.ConnectProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/**
 * Configures PostgreSQL-backed Spring Authorization Server repositories and synchronizes
 * YAML resource-server definitions without pre-registering clients unless explicitly seeded.
 */
@Slf4j
@Configuration
class RegisteredClientConfiguration {

    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    @Bean
    StatusAwareRegisteredClientRepository registeredClientRepository(
            JdbcOperations jdbcOperations, ClientCatalogPort clientCatalog
    ) {
        return new StatusAwareRegisteredClientRepository(
                new JdbcRegisteredClientRepository(jdbcOperations),
                clientCatalog
        );
    }

    @Bean
    ApplicationRunner catalogStartupSynchronizer(
            ConnectProperties properties, ConfiguredClientCatalog clientCatalog, ClientRegistrationPort registrationPort
    ) {
        return _ -> {
            properties.resourceServers().forEach(clientCatalog::upsertResourceServer);
            log.info("[CLIENT-CATALOG] Synchronized {} resource server(s) from YAML configuration",
                    properties.resourceServers().size());
            if (!properties.registration().seedClients().isEmpty()) {
                properties.registration().seedClients().forEach((clientId, spec) -> {
                    if (clientCatalog.findByClientId(clientId).isEmpty()) {
                        registrationPort.register(ClientRegistrationCommand.builder()
                                .clientId(clientId)
                                .clientName(clientId)
                                .clientSecret(spec.clientSecret())
                                .profileName(spec.profile())
                                .tenantId(spec.tenantId())
                                .audiences(spec.audiences())
                                .scopes(spec.scopes())
                                .roles(spec.roles())
                                .grantTypes(spec.grantTypes())
                                .authenticationMethods(spec.authenticationMethods())
                                .redirectUris(spec.redirectUris())
                                .postLogoutRedirectUris(spec.postLogoutRedirectUris())
                                .build());
                    }
                });
                log.info("[CLIENT-CATALOG] Verified {} optional seed client(s)",
                        properties.registration().seedClients().size());
            }
        };
    }

    @Bean
    OAuth2AuthorizationService authorizationService(
            JdbcOperations jdbcOperations, RegisteredClientRepository registeredClientRepository
    ) {
        return new JdbcOAuth2AuthorizationService(jdbcOperations, registeredClientRepository);
    }

    @Bean
    OAuth2AuthorizationConsentService authorizationConsentService(
            JdbcOperations jdbcOperations, RegisteredClientRepository registeredClientRepository
    ) {
        return new JdbcOAuth2AuthorizationConsentService(jdbcOperations, registeredClientRepository);
    }
}
