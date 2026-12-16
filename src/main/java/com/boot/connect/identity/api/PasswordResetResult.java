package com.boot.connect.identity.api;

import lombok.Builder;

/**
 * Response payload for password recovery requests.
 */
@Builder
public record PasswordResetResult(
        boolean accepted,
        String message
) {
}
