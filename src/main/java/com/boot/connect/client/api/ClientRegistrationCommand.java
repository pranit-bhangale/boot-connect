package com.boot.connect.client.api;

import lombok.Builder;

import java.util.List;

/**
 * Immutable command representing a request from a server or application to register for OAuth2 / OIDC tokens.
 */
@Builder
public record ClientRegistrationCommand(
        String clientId,
        String clientName,
        String clientSecret,
        String profileName,
        String tenantId,
        List<String> audiences,
        List<String> scopes,
        List<String> roles,
        List<String> grantTypes,
        List<String> authenticationMethods,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        Boolean requireProofKey,
        Boolean requireAuthorizationConsent,
        boolean overwriteRequested
) {
    public ClientRegistrationCommand {
        audiences = audiences != null ? List.copyOf(audiences) : List.of();
        scopes = scopes != null ? List.copyOf(scopes) : List.of();
        roles = roles != null ? List.copyOf(roles) : List.of();
        grantTypes = grantTypes != null ? List.copyOf(grantTypes) : List.of();
        authenticationMethods = authenticationMethods != null ? List.copyOf(authenticationMethods) : List.of();
        redirectUris = redirectUris != null ? List.copyOf(redirectUris) : List.of();
        postLogoutRedirectUris = postLogoutRedirectUris != null ? List.copyOf(postLogoutRedirectUris) : List.of();
    }
}
