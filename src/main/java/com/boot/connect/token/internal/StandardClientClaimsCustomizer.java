package com.boot.connect.token.internal;

import com.boot.connect.client.api.RegisteredClientDescriptor;
import com.boot.connect.identity.api.UserIdentityDescriptor;
import com.boot.connect.identity.api.UserIdentityPort;
import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Populates canonical audience, client identity, tenant, and role claims on access JWTs
 * for both M2M ({@code client_credentials}) and user ({@code authorization_code}) flows.
 */
@Component
@RequiredArgsConstructor
class StandardClientClaimsCustomizer implements TokenClaimCustomizer {

    private final UserIdentityPort userIdentityPort;
    private final ConnectProperties properties;

    @Override
    public boolean supports(JwtEncodingContext context) {
        return OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
    }

    @Override
    public void customize(JwtEncodingContext context, RegisteredClientDescriptor descriptor) {
        String clientId = descriptor.clientId();
        if (!descriptor.audiences().isEmpty()) context.getClaims().audience(new ArrayList<>(descriptor.audiences()));
        context.getClaims().claim(ConnectConstants.CLAIM_AZP, clientId);
        context.getClaims().claim(ConnectConstants.CLAIM_CLIENT_ID, clientId);
        boolean isClientCredentials = AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType());
        if (isClientCredentials) {
            applyTenantAndRoles(context, descriptor.tenantId(), descriptor.roles());
            return;
        }
        Authentication principal = context.getPrincipal();
        Optional<UserIdentityDescriptor> user = resolveUser(principal, descriptor.tenantId());
        String tenantId = user.map(UserIdentityDescriptor::tenantId).orElse(descriptor.tenantId());
        List<String> roles = user.map(UserIdentityDescriptor::roles)
                .filter(r -> !r.isEmpty())
                .orElse(descriptor.roles());
        applyTenantAndRoles(context, tenantId, roles);
    }

    private void applyTenantAndRoles(JwtEncodingContext context, String tenantId, List<String> roles) {
        if (properties.oidc().includeTenantClaim() && tenantId != null && !tenantId.isBlank()) {
            context.getClaims().claim(ConnectConstants.CLAIM_TENANT_ID, tenantId);
        }
        if (properties.oidc().includeRolesClaim() && roles != null && !roles.isEmpty()) {
            context.getClaims().claim(ConnectConstants.CLAIM_ROLES, new ArrayList<>(roles));
        }
    }

    private Optional<UserIdentityDescriptor> resolveUser(Authentication principal, String clientTenantId) {
        if (principal == null) return Optional.empty();
        return userIdentityPort.findByTenantAndUsername(clientTenantId, principal.getName())
                .or(() -> userIdentityPort.findByUsername(principal.getName()));
    }
}
