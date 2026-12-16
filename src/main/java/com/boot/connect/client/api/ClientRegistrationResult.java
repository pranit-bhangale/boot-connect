package com.boot.connect.client.api;

import lombok.Builder;

import java.time.Instant;
import java.util.List;

/**
 * Result returned after a server/client passes YAML policy validation and is persisted in PostgreSQL.
 */
@Builder
public record ClientRegistrationResult(
        RegisteredClientDescriptor descriptor,
        String rawClientSecret,
        Instant clientIdIssuedAt,
        List<String> authenticationMethods,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        boolean requireProofKey,
        boolean requireAuthorizationConsent
) {
    public ClientRegistrationResult {
        authenticationMethods = authenticationMethods != null ? List.copyOf(authenticationMethods) : List.of();
        redirectUris = redirectUris != null ? List.copyOf(redirectUris) : List.of();
        postLogoutRedirectUris = postLogoutRedirectUris != null ? List.copyOf(postLogoutRedirectUris) : List.of();
    }
}
