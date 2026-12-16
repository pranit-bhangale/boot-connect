package com.boot.connect.token.internal;

import com.boot.connect.client.api.RegisteredClientDescriptor;
import com.boot.connect.identity.api.UserIdentityDescriptor;
import com.boot.connect.identity.api.UserIdentityPort;
import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Optional;
import java.util.Set;

/**
 * Enriches OIDC {@code id_token} JWTs with standard OIDC user claims, tenant context, and roles.
 */
@Component
@RequiredArgsConstructor
class OidcIdTokenClaimsCustomizer implements TokenClaimCustomizer {

    private final UserIdentityPort userIdentityPort;
    private final ConnectProperties properties;

    @Override
    public boolean supports(JwtEncodingContext context) {
        return properties.oidc().enabled() && OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue());
    }

    @Override
    public void customize(JwtEncodingContext context, RegisteredClientDescriptor descriptor) {
        context.getClaims().claim(ConnectConstants.CLAIM_AZP, descriptor.clientId());
        Authentication principal = context.getPrincipal();
        if (principal == null) return;
        Set<String> scopes = context.getAuthorizedScopes();
        Optional<UserIdentityDescriptor> maybeUser = userIdentityPort
                .findByTenantAndUsername(descriptor.tenantId(), principal.getName())
                .or(() -> userIdentityPort.findByUsername(principal.getName()));
        if (maybeUser.isEmpty()) {
            if (scopes.contains(OidcScopes.PROFILE)) {
                context.getClaims().claim(ConnectConstants.CLAIM_PREFERRED_USERNAME, principal.getName());
            }
            return;
        }
        UserIdentityDescriptor user = maybeUser.get();
        if (scopes.contains(OidcScopes.PROFILE)) {
            context.getClaims().claim(ConnectConstants.CLAIM_PREFERRED_USERNAME, user.username());
            if (user.fullName() != null && !user.fullName().isBlank()) {
                context.getClaims().claim(ConnectConstants.CLAIM_NAME, user.fullName());
            }
        }
        if (scopes.contains(OidcScopes.EMAIL) && user.email() != null && !user.email().isBlank()) {
            context.getClaims().claim(ConnectConstants.CLAIM_EMAIL, user.email());
            context.getClaims().claim(ConnectConstants.CLAIM_EMAIL_VERIFIED, user.emailVerified());
        }
        if (properties.oidc().includeTenantClaim() && user.tenantId() != null && !user.tenantId().isBlank()) {
            context.getClaims().claim(ConnectConstants.CLAIM_TENANT_ID, user.tenantId());
        }
        if (properties.oidc().includeRolesClaim() && !user.roles().isEmpty()) {
            context.getClaims().claim(ConnectConstants.CLAIM_ROLES, new ArrayList<>(user.roles()));
        }
    }
}
