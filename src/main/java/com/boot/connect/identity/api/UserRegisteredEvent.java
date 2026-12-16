package com.boot.connect.identity.api;

import lombok.Builder;

import java.time.Instant;

/**
 * Domain event emitted when a new user registers.
 */
@Builder
public record UserRegisteredEvent(
        String userId,
        String tenantId,
        String username,
        String email,
        Instant timestamp
) {
    public UserRegisteredEvent {
        if (timestamp == null) {
            timestamp = Instant.now();
        }
    }
}
