package com.boot.connect.identity.api;

import lombok.Builder;

import java.util.List;

/**
 * Non-secret OIDC user identity attributes for token/ID-token customization and UserInfo responses.
 */
@Builder
public record UserIdentityDescriptor(
        String username,
        String tenantId,
        String email,
        boolean emailVerified,
        String fullName,
        List<String> roles,
        boolean enabled
) {
    public UserIdentityDescriptor {
        roles = roles != null ? List.copyOf(roles) : List.of();
    }
}
