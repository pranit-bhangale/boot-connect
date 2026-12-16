package com.boot.connect.client.internal;

import com.boot.connect.client.api.ClientRegistrationCommand;
import com.boot.connect.shared.api.ClientPolicyViolationException;
import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.ConnectProperties.ClientProfileSpec;
import org.springframework.stereotype.Component;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Resolves defaults from the YAML profile and registration settings into a {@link ResolvedClientPolicy}.
 */
@Component
class ClientPolicyResolver {

    ResolvedClientPolicy resolve(ClientRegistrationCommand command, ConnectProperties properties) {
        String profileName = hasText(command.profileName())
                ? command.profileName().trim()
                : properties.registration().defaultProfile();

        ClientProfileSpec profile = properties.profiles().get(profileName);
        if (profile == null) {
            if (hasText(command.profileName()) || properties.profiles().isEmpty()) {
                if (hasText(command.profileName())) {
                    throw new ClientPolicyViolationException(
                            "Unknown client profile '%s'. Declared YAML profiles: %s"
                                    .formatted(profileName, properties.profiles().keySet()));
                }
                profile = ClientProfileSpec.builder().build();
            } else {
                throw new ClientPolicyViolationException(
                        "Default registration profile '%s' is not declared under boot.connect.profiles"
                                .formatted(profileName));
            }
        }

        String clientId = hasText(command.clientId())
                ? command.clientId().trim()
                : "srv-" + UUID.randomUUID().toString().replace("-", "").substring(0, 16);

        String clientName = hasText(command.clientName()) ? command.clientName().trim() : clientId;
        String tenantId = hasText(command.tenantId()) ? command.tenantId().trim() : ConnectConstants.DEFAULT_TENANT_ID;

        List<String> grantTypes = !command.grantTypes().isEmpty()
                ? deduplicate(command.grantTypes())
                : deduplicate(profile.grantTypes());

        List<String> authMethods = !command.authenticationMethods().isEmpty()
                ? deduplicate(command.authenticationMethods())
                : deduplicate(profile.authenticationMethods());

        List<String> scopes = resolveScopes(command.scopes(), profile.defaultScopes(), grantTypes);

        List<String> roles = !command.roles().isEmpty()
                ? deduplicate(command.roles())
                : List.of(ConnectConstants.DEFAULT_CLIENT_ROLE);

        boolean requireProofKey = command.requireProofKey() != null
                ? command.requireProofKey()
                : profile.requireProofKey();

        boolean requireConsent = command.requireAuthorizationConsent() != null
                ? command.requireAuthorizationConsent()
                : (profile.requireAuthorizationConsent() || properties.oidc().consentRequired());

        return ResolvedClientPolicy.builder()
                .clientId(clientId)
                .clientName(clientName)
                .rawSecret(command.clientSecret())
                .profileName(profileName)
                .profile(profile)
                .tenantId(tenantId)
                .audiences(deduplicate(command.audiences()))
                .scopes(scopes)
                .roles(roles)
                .grantTypes(grantTypes)
                .authenticationMethods(authMethods)
                .redirectUris(deduplicate(command.redirectUris()))
                .postLogoutRedirectUris(deduplicate(command.postLogoutRedirectUris()))
                .requireProofKey(requireProofKey)
                .requireAuthorizationConsent(requireConsent)
                .overwriteRequested(command.overwriteRequested())
                .build();
    }

    private static List<String> resolveScopes(
            List<String> requestedScopes, List<String> profileDefaultScopes, List<String> grantTypes
    ) {
        Set<String> merged = new LinkedHashSet<>();
        if (!requestedScopes.isEmpty()) {
            merged.addAll(requestedScopes);
        } else {
            merged.addAll(profileDefaultScopes);
        }
        if (grantTypes.contains(ConnectConstants.GRANT_AUTHORIZATION_CODE) && merged.isEmpty()) {
            merged.add(ConnectConstants.SCOPE_OPENID);
        }
        return List.copyOf(merged);
    }

    private static List<String> deduplicate(List<String> values) {
        if (values == null || values.isEmpty()) {
            return List.of();
        }
        return values.stream()
                .filter(ClientPolicyResolver::hasText)
                .map(String::trim)
                .distinct()
                .toList();
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
