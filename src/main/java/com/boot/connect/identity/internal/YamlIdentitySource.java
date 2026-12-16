package com.boot.connect.identity.internal;

import com.boot.connect.identity.api.UserIdentityDescriptor;
import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.ConnectProperties.OidcUserSpec;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.Optional;

/**
 * YAML-backed {@link IdentitySourceStrategy} reading optional {@code boot.connect.oidc.users}.
 */
@Order(100)
@Component
class YamlIdentitySource implements IdentitySourceStrategy {

    private final ConnectProperties properties;

    YamlIdentitySource(ConnectProperties properties) {
        this.properties = properties;
    }

    @Override
    public Optional<LoadedUser> loadByTenantAndUsername(String tenantId, String username) {
        if (username == null || username.isBlank()) return Optional.empty();
        OidcUserSpec spec = properties.oidc().users().get(username.trim());
        if (spec == null) return Optional.empty();
        if (tenantId != null
                && !tenantId.isBlank()
                && !tenantId.trim().equals(spec.tenantId())) return Optional.empty();
        UserIdentityDescriptor descriptor = UserIdentityDescriptor.builder()
                .username(username.trim())
                .tenantId(spec.tenantId())
                .email(spec.email())
                .emailVerified(spec.emailVerified())
                .fullName(spec.fullName())
                .roles(spec.roles())
                .enabled(spec.enabled())
                .build();
        return Optional.of(LoadedUser.builder()
                .descriptor(descriptor)
                .passwordSpec(spec.password())
                .build());
    }
}
