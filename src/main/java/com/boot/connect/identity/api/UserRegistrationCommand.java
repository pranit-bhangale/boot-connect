package com.boot.connect.identity.api;

import com.boot.connect.shared.api.ConnectConstants;
import lombok.Builder;

import java.util.List;

/**
 * Command for registering a new end-user identity scoped to a tenant/company code.
 */
@Builder
public record UserRegistrationCommand(
        String tenantId,
        String username,
        String email,
        String fullName,
        String password,
        List<String> roles
) {
    public UserRegistrationCommand {
        tenantId = (tenantId == null || tenantId.isBlank()) ? ConnectConstants.DEFAULT_TENANT_ID : tenantId.trim();
        roles = (roles != null && !roles.isEmpty()) ? List.copyOf(roles) : List.of(ConnectConstants.DEFAULT_USER_ROLE);
    }
}
