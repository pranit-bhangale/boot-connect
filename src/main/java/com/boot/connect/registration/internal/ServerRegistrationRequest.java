package com.boot.connect.registration.internal;

import lombok.Builder;

import java.util.List;

/**
 * Typed JSON request payload for {@code POST /api/v1/clients/register}.
 */
@Builder
record ServerRegistrationRequest(
        String clientId,
        String clientName,
        String clientSecret,
        String profile,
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
        Boolean overwrite
) {
}
