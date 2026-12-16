package com.boot.connect.client.internal;

import com.boot.connect.shared.api.ClientPolicyViolationException;
import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.ConnectProperties.ResourceServerSpec;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * Enforces audience and scope boundaries against YAML {@code boot.connect.resource-servers} and OIDC standard scopes.
 */
@Order(2)
@Component
class AudienceScopeBoundaryValidator implements ClientPolicyValidator {

    @Override
    public void validate(ResolvedClientPolicy policy, ConnectProperties properties) {
        if (policy.scopes().isEmpty()) {
            throw new ClientPolicyViolationException("At least one scope must be requested");
        }
        List<String> profileAllowed = policy.profile().allowedScopes();
        if (!profileAllowed.isEmpty()) {
            for (String scope : policy.scopes()) {
                if (!profileAllowed.contains(scope)) {
                    throw new ClientPolicyViolationException(
                            "Scope '%s' is not permitted by profile '%s'".formatted(scope, policy.profileName()));
                }
            }
        }
        boolean isClientCredentials = policy.grantTypes().contains(ConnectConstants.GRANT_CLIENT_CREDENTIALS);
        if (isClientCredentials && policy.audiences().isEmpty()) {
            throw new ClientPolicyViolationException(
                    "client_credentials clients must declare at least one audience in boot.connect.resource-servers");
        }

        Map<String, ResourceServerSpec> resourceServers = properties.resourceServers();
        List<ResourceServerSpec> declaredAudiences = policy.audiences().stream()
                .map(audience -> {
                    ResourceServerSpec rs = resourceServers.get(audience);
                    if (rs == null) {
                        throw new ClientPolicyViolationException(
                                "Client '%s' references unknown audience '%s' not declared under boot.connect.resource-servers"
                                        .formatted(policy.clientId(), audience));
                    }
                    return rs;
                })
                .toList();

        for (String scope : policy.scopes()) {
            if (ConnectConstants.OIDC_STANDARD_SCOPES.contains(scope)
                    && policy.grantTypes().contains(ConnectConstants.GRANT_AUTHORIZATION_CODE)) {
                continue;
            }
            if (declaredAudiences.isEmpty()) {
                throw new ClientPolicyViolationException(
                        "Non-OIDC scope '%s' requires at least one matching audience in boot.connect.resource-servers"
                                .formatted(scope));
            }
            boolean permitted = declaredAudiences.stream().anyMatch(rs -> matchesResourceServer(scope, rs));
            if (!permitted) {
                throw new ClientPolicyViolationException(
                        "Client '%s' requests scope '%s' outside the scope boundary of audiences %s"
                                .formatted(policy.clientId(), scope, policy.audiences()));
            }
        }
    }

    private static boolean matchesResourceServer(String scope, ResourceServerSpec rs) {
        if (!rs.allowedScopes().isEmpty()) {
            return rs.allowedScopes().contains(scope);
        }
        return !rs.scopePrefix().isBlank() && scope.startsWith(rs.scopePrefix());
    }
}
