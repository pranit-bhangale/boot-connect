package com.boot.connect.client.internal;

import com.boot.connect.shared.api.ClientPolicyViolationException;
import com.boot.connect.shared.api.ConnectProperties;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.List;

/**
 * Validates redirect URIs and post-logout redirect URIs for authorization_code / OIDC clients.
 */
@Order(3)
@Component
class RedirectUriPolicyValidator implements ClientPolicyValidator {

    @Override
    public void validate(ResolvedClientPolicy policy, ConnectProperties properties) {
        boolean requiresRedirect = policy.grantTypes().contains("authorization_code");
        if (requiresRedirect && policy.redirectUris().isEmpty()) {
            throw new ClientPolicyViolationException(
                    "authorization_code grant requires at least one redirect_uri");
        }
        int maxUris = properties.registration().maxRedirectUris();
        if (policy.redirectUris().size() > maxUris || policy.postLogoutRedirectUris().size() > maxUris) {
            throw new ClientPolicyViolationException(
                    "Number of redirect URIs exceeds configured maximum of %d".formatted(maxUris));
        }
        validateUriList(policy.redirectUris(), "redirect_uri", properties);
        validateUriList(policy.postLogoutRedirectUris(), "post_logout_redirect_uri", properties);
    }

    private static void validateUriList(List<String> uris, String field, ConnectProperties properties) {
        boolean allowWildcard = properties.registration().allowWildcardRedirectUris();
        for (String rawUri : uris) {
            if (!allowWildcard && rawUri.contains("*")) {
                throw new ClientPolicyViolationException(
                        "Wildcard characters are not allowed in %s: %s".formatted(field, rawUri));
            }
            URI parsed;
            try {
                parsed = URI.create(rawUri);
            } catch (IllegalArgumentException ex) {
                throw new ClientPolicyViolationException("Invalid %s '%s'".formatted(field, rawUri));
            }
            if (!parsed.isAbsolute() || parsed.getFragment() != null) {
                throw new ClientPolicyViolationException(
                        "%s must be an absolute URI without fragment: %s".formatted(field, rawUri));
            }
        }
    }
}
