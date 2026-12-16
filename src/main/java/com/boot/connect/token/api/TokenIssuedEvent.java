package com.boot.connect.token.api;

import lombok.Builder;

import java.time.Instant;
import java.util.Set;

/**
 * Domain event published whenever an access JWT or OIDC ID token is minted (never includes the raw token string).
 */
@Builder
public record TokenIssuedEvent(
        String clientId,
        String principalName,
        String tokenType,
        String grantType,
        String audience,
        Set<String> scopes,
        Instant timestamp
) {
    public TokenIssuedEvent {
        scopes = scopes != null ? Set.copyOf(scopes) : Set.of();
        if (timestamp == null) timestamp = Instant.now();
    }

    public static TokenIssuedEvent of(
            String clientId, String principalName, String tokenType, String grantType, String audience, Set<String> scopes
    ) {
        return TokenIssuedEvent.builder()
                .clientId(clientId)
                .principalName(principalName)
                .tokenType(tokenType)
                .grantType(grantType)
                .audience(audience)
                .scopes(scopes)
                .timestamp(Instant.now())
                .build();
    }
}
