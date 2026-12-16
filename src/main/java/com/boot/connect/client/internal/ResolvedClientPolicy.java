package com.boot.connect.client.internal;

import com.boot.connect.shared.api.ConnectProperties.ClientProfileSpec;
import lombok.Builder;

import java.util.List;

/**
 * Normalized, profile-merged client registration policy before validation and persistence.
 */
@Builder
record ResolvedClientPolicy(
        String clientId,
        String clientName,
        String rawSecret,
        String profileName,
        ClientProfileSpec profile,
        String tenantId,
        List<String> audiences,
        List<String> scopes,
        List<String> roles,
        List<String> grantTypes,
        List<String> authenticationMethods,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        boolean requireProofKey,
        boolean requireAuthorizationConsent,
        boolean overwriteRequested
) {
    boolean isPublicClient() {
        return authenticationMethods.size() == 1 && "none".equalsIgnoreCase(authenticationMethods.getFirst());
    }
}
