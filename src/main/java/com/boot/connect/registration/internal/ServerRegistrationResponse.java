package com.boot.connect.registration.internal;

import com.boot.connect.client.api.ClientRegistrationResult;
import com.boot.connect.client.api.RegisteredClientDescriptor;
import lombok.Builder;

import java.time.Instant;
import java.util.List;

/**
 * Typed JSON response returned after successful server/client registration.
 */
@Builder
record ServerRegistrationResponse(
        String clientId,
        String clientName,
        String clientSecret,
        Instant clientIdIssuedAt,
        String profile,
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
        String status,
        long version
) {
    static ServerRegistrationResponse from(ClientRegistrationResult result) {
        RegisteredClientDescriptor d = result.descriptor();
        return ServerRegistrationResponse.builder()
                .clientId(d.clientId())
                .clientName(d.clientName())
                .clientSecret(result.rawClientSecret())
                .clientIdIssuedAt(result.clientIdIssuedAt())
                .profile(d.profileName())
                .tenantId(d.tenantId())
                .audiences(d.audiences())
                .scopes(d.scopes())
                .roles(d.roles())
                .grantTypes(d.grantTypes())
                .authenticationMethods(result.authenticationMethods())
                .redirectUris(result.redirectUris())
                .postLogoutRedirectUris(result.postLogoutRedirectUris())
                .requireProofKey(result.requireProofKey())
                .requireAuthorizationConsent(result.requireAuthorizationConsent())
                .status(d.status())
                .version(d.version())
                .build();
    }
}
