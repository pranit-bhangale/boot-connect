package com.boot.connect.client.api;

import lombok.Builder;

import java.time.Instant;
import java.util.List;

/**
 * Domain event published when a server/client is successfully registered in PostgreSQL.
 */
@Builder
public record ClientRegisteredEvent(
        String clientId,
        String profileName,
        String tenantId,
        List<String> audiences,
        List<String> grantTypes,
        Instant timestamp
) {
    public ClientRegisteredEvent {
        audiences = audiences != null ? List.copyOf(audiences) : List.of();
        grantTypes = grantTypes != null ? List.copyOf(grantTypes) : List.of();
        if (timestamp == null) timestamp = Instant.now();
    }
}
