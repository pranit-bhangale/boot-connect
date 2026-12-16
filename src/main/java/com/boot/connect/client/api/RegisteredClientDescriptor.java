package com.boot.connect.client.api;

import com.boot.connect.shared.api.ConnectConstants;
import lombok.Builder;

import java.util.List;

/**
 * Non-secret metadata and policy descriptor for a dynamically registered OAuth2 / OIDC client.
 */
@Builder
public record RegisteredClientDescriptor(
        String clientId,
        String clientName,
        String profileName,
        String tenantId,
        List<String> audiences,
        List<String> scopes,
        List<String> roles,
        List<String> grantTypes,
        String status,
        long version
) {
    public RegisteredClientDescriptor {
        audiences = audiences != null ? List.copyOf(audiences) : List.of();
        scopes = scopes != null ? List.copyOf(scopes) : List.of();
        roles = roles != null ? List.copyOf(roles) : List.of();
        grantTypes = grantTypes != null ? List.copyOf(grantTypes) : List.of();
        status = (status == null || status.isBlank()) ? ConnectConstants.STATUS_ACTIVE : status;
    }

    public boolean isActive() {
        return ConnectConstants.STATUS_ACTIVE.equalsIgnoreCase(status);
    }
}
