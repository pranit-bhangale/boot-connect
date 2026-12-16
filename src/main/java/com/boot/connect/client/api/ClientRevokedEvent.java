package com.boot.connect.client.api;

import lombok.Builder;

import java.time.Instant;

/**
 * Domain event published when a registered client is revoked.
 */
@Builder
public record ClientRevokedEvent(
        String clientId,
        Instant timestamp
) {
    public ClientRevokedEvent {
        if (timestamp == null) {
            timestamp = Instant.now();
        }
    }
}
