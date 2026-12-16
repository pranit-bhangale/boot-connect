package com.boot.connect.identity.internal;

import com.boot.connect.identity.api.UserIdentityDescriptor;
import lombok.Builder;

import java.util.Optional;

/**
 * Strategy interface for resolving OIDC user credentials and profile claims from a configurable source.
 */
interface IdentitySourceStrategy {

    Optional<LoadedUser> loadByTenantAndUsername(String tenantId, String username);

    @Builder
    record LoadedUser(UserIdentityDescriptor descriptor, String passwordSpec) {
    }
}
