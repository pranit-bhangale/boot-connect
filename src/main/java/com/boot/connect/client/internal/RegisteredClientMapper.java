package com.boot.connect.client.internal;

import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.ConnectProperties.ClientProfileSpec;
import com.boot.connect.shared.api.ConnectProperties.TokenSpec;
import lombok.Builder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

/**
 * Factory converting a {@link ResolvedClientPolicy} and YAML profile settings into a Spring Security {@link RegisteredClient}.
 */
@Component
class RegisteredClientMapper {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final Map<String, ClientAuthenticationMethod> AUTH_METHOD_MAP = Map.of(
            ConnectConstants.AUTH_CLIENT_SECRET_BASIC, ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
            ConnectConstants.AUTH_CLIENT_SECRET_POST, ClientAuthenticationMethod.CLIENT_SECRET_POST,
            ConnectConstants.AUTH_NONE, ClientAuthenticationMethod.NONE,
            ConnectConstants.AUTH_PRIVATE_KEY_JWT, ClientAuthenticationMethod.PRIVATE_KEY_JWT
    );

    private static final Map<String, AuthorizationGrantType> GRANT_TYPE_MAP = Map.of(
            ConnectConstants.GRANT_CLIENT_CREDENTIALS, AuthorizationGrantType.CLIENT_CREDENTIALS,
            ConnectConstants.GRANT_AUTHORIZATION_CODE, AuthorizationGrantType.AUTHORIZATION_CODE,
            ConnectConstants.GRANT_REFRESH_TOKEN, AuthorizationGrantType.REFRESH_TOKEN
    );

    MappedClient map(
            ResolvedClientPolicy policy,
            String existingInternalId,
            ConnectProperties properties,
            PasswordEncoder passwordEncoder
    ) {
        Instant issuedAt = Instant.now();
        String internalId = existingInternalId != null ? existingInternalId : UUID.randomUUID().toString();
        String rawSecret = resolveRawSecret(policy, properties);
        RegisteredClient.Builder builder = RegisteredClient.withId(internalId)
                .clientId(policy.clientId())
                .clientIdIssuedAt(issuedAt)
                .clientName(policy.clientName())
                .tokenSettings(buildTokenSettings(policy.profile(), properties.token()))
                .clientSettings(buildClientSettings(policy));
        if (rawSecret != null) builder.clientSecret(passwordEncoder.encode(rawSecret));
        policy.authenticationMethods()
                .stream()
                .map(AUTH_METHOD_MAP::get)
                .forEach(builder::clientAuthenticationMethod);
        policy.grantTypes()
                .stream()
                .map(GRANT_TYPE_MAP::get)
                .forEach(builder::authorizationGrantType);
        policy.scopes().forEach(builder::scope);
        policy.redirectUris().forEach(builder::redirectUri);
        policy.postLogoutRedirectUris().forEach(builder::postLogoutRedirectUri);
        return MappedClient.builder()
                .registeredClient(builder.build())
                .rawClientSecret(rawSecret)
                .issuedAt(issuedAt)
                .build();
    }

    private static String resolveRawSecret(ResolvedClientPolicy policy, ConnectProperties properties) {
        if (policy.isPublicClient()) return null;
        if (policy.rawSecret() != null && !policy.rawSecret().isBlank()) return policy.rawSecret();
        byte[] bytes = new byte[properties.registration().defaultSecretByteLength()];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static TokenSettings buildTokenSettings(ClientProfileSpec profile, TokenSpec defaults) {
        Duration accessTtl = profile.accessTokenTtl() != null ? profile.accessTokenTtl() : defaults.accessTokenTtl();
        Duration refreshTtl = profile.refreshTokenTtl() != null ? profile.refreshTokenTtl() : defaults.refreshTokenTtl();
        boolean reuseRefresh = profile.reuseRefreshTokens() != null ? profile.reuseRefreshTokens() : defaults.reuseRefreshTokens();
        return TokenSettings.builder()
                .accessTokenTimeToLive(accessTtl)
                .refreshTokenTimeToLive(refreshTtl)
                .authorizationCodeTimeToLive(defaults.authorizationCodeTtl())
                .reuseRefreshTokens(reuseRefresh)
                .build();
    }

    private static ClientSettings buildClientSettings(ResolvedClientPolicy policy) {
        return ClientSettings.builder()
                .requireProofKey(policy.requireProofKey())
                .requireAuthorizationConsent(policy.requireAuthorizationConsent())
                .build();
    }

    @Builder
    record MappedClient(RegisteredClient registeredClient, String rawClientSecret, Instant issuedAt) {
    }
}
