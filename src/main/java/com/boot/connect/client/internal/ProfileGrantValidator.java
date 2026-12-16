package com.boot.connect.client.internal;

import com.boot.connect.shared.api.ClientPolicyViolationException;
import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectProperties;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * Validates registration availability, allowed grant types, and supported authentication methods.
 */
@Order(1)
@Component
class ProfileGrantValidator implements ClientPolicyValidator {

    @Override
    public void validate(ResolvedClientPolicy policy, ConnectProperties properties) {
        if (!properties.registration().enabled()) {
            throw new ClientPolicyViolationException("Dynamic client registration is disabled by server configuration");
        }
        if (policy.grantTypes().isEmpty()) {
            throw new ClientPolicyViolationException("At least one grant_type must be specified");
        }
        Set<String> allowedGrants = Set.copyOf(properties.registration().allowedGrantTypes());
        for (String grant : policy.grantTypes()) {
            if (!allowedGrants.contains(grant)) {
                throw new ClientPolicyViolationException(
                        "Grant type '%s' is not permitted. Allowed grant types: %s".formatted(grant, allowedGrants));
            }
        }
        if (policy.grantTypes().contains(ConnectConstants.GRANT_REFRESH_TOKEN)
                && !policy.grantTypes().contains(ConnectConstants.GRANT_AUTHORIZATION_CODE)) {
            throw new ClientPolicyViolationException("refresh_token grant requires authorization_code grant");
        }
        if (policy.authenticationMethods().isEmpty()) {
            throw new ClientPolicyViolationException("At least one client authentication method is required");
        }
        for (String method : policy.authenticationMethods()) {
            if (!ConnectConstants.SUPPORTED_AUTH_METHODS.contains(method)) {
                throw new ClientPolicyViolationException(
                        "Unsupported client authentication method '%s'".formatted(method));
            }
        }
        if (policy.authenticationMethods().contains(ConnectConstants.AUTH_NONE)
                && policy.authenticationMethods().size() > 1) {
            throw new ClientPolicyViolationException("Public auth method 'none' cannot be combined with secret methods");
        }
        if (policy.isPublicClient() && policy.grantTypes().contains(ConnectConstants.GRANT_CLIENT_CREDENTIALS)) {
            throw new ClientPolicyViolationException("client_credentials grant cannot use public auth method 'none'");
        }
        if (policy.isPublicClient() && !policy.requireProofKey()) {
            throw new ClientPolicyViolationException("Public clients must require PKCE (requireProofKey=true)");
        }
    }
}
