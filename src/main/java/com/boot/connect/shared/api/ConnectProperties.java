package com.boot.connect.shared.api;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import lombok.Builder;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Strongly-typed, YAML-driven configuration for the OAuth 2.1 / OIDC Authorization Server,
 * dynamic server registration, internal security rules, UI branding, and API endpoint policies.
 */
@Builder
@Validated
@ConfigurationProperties(prefix = ConnectConstants.PROPERTIES_PREFIX, ignoreUnknownFields = false)
public record ConnectProperties(
        @NotBlank @DefaultValue("http://localhost:9000") String issuerUri,
        @NotNull @Valid @DefaultValue EndpointsSpec endpoints,
        @NotNull @Valid @DefaultValue SecuritySpec security,
        @NotNull @Valid @DefaultValue UiSpec ui,
        @NotNull @Valid @DefaultValue TokenSpec token,
        @NotNull @Valid @DefaultValue JwkSpec jwk,
        @NotNull Map<@NotBlank String, @Valid ResourceServerSpec> resourceServers,
        @NotNull Map<@NotBlank String, @Valid ClientProfileSpec> profiles,
        @NotNull @Valid @DefaultValue RegistrationSpec registration,
        @NotNull @Valid @DefaultValue OidcSpec oidc,
        @NotNull @Valid @DefaultValue CacheSpec cache
) {

    public ConnectProperties {
        resourceServers = resourceServers != null ? Map.copyOf(resourceServers) : Map.of();
        profiles = profiles != null ? Map.copyOf(profiles) : Map.of();
    }

    /**
     * Configurable OAuth2 / OIDC protocol endpoint paths.
     */
    @Builder
    public record EndpointsSpec(
            @NotBlank @DefaultValue("/oauth2/authorize") String authorizationEndpoint,
            @NotBlank @DefaultValue("/oauth2/token") String tokenEndpoint,
            @NotBlank @DefaultValue("/oauth2/jwks") String jwkSetEndpoint,
            @NotBlank @DefaultValue("/oauth2/introspect") String tokenIntrospectionEndpoint,
            @NotBlank @DefaultValue("/oauth2/revoke") String tokenRevocationEndpoint,
            @NotBlank @DefaultValue("/oauth2/register") String clientRegistrationEndpoint,
            @NotBlank @DefaultValue("/userinfo") String oidcUserInfoEndpoint,
            @NotBlank @DefaultValue("/connect/logout") String oidcLogoutEndpoint
    ) {
    }

    /**
     * Generic YAML-driven security configuration for internal endpoints, actuator, and REST APIs.
     */
    @Builder
    public record SecuritySpec(
            List<@NotBlank String> permitAllPaths,
            List<@NotBlank String> csrfIgnorePaths,
            @NotBlank @DefaultValue(ConnectConstants.DEFAULT_REGISTRATION_API_PATH) String registrationApiBasePath,
            @DefaultValue("true") boolean formLoginEnabled,
            @DefaultValue("true") boolean httpBasicEnabled,
            List<@Valid EndpointRuleSpec> endpointRules
    ) {
        public SecuritySpec {
            permitAllPaths = permitAllPaths != null && !permitAllPaths.isEmpty()
                    ? List.copyOf(permitAllPaths)
                    : List.of("/actuator/health/**", "/actuator/info", "/error");
            csrfIgnorePaths = csrfIgnorePaths != null && !csrfIgnorePaths.isEmpty()
                    ? List.copyOf(csrfIgnorePaths)
                    : List.of("/api/v1/clients/**", "/oauth2/register");
            endpointRules = endpointRules != null ? List.copyOf(endpointRules) : List.of();
        }
    }

    /**
     * UI branding and multi-tenant login presentation properties driven from YAML.
     */
    @Builder
    public record UiSpec(
            @NotBlank @DefaultValue("Boot Connect") String title,
            @NotBlank @DefaultValue("Multi-Tenant OAuth 2.1 & OIDC Identity Server") String subtitle,
            @DefaultValue("true") boolean requireTenantCode,
            @NotBlank @DefaultValue("/workspace") String defaultRedirectAfterLogin
    ) {
    }

    public enum AccessPolicy {
        PERMIT_ALL,
        AUTHENTICATED,
        HAS_SCOPE,
        HAS_ROLE,
        HAS_ANY_AUTHORITY,
        DENY_ALL
    }

    /**
     * Declarative per-path authorization rule configurable via YAML.
     */
    @Builder
    public record EndpointRuleSpec(
            @NotEmpty List<@NotBlank String> patterns,
            List<@NotBlank String> methods,
            @NotNull @DefaultValue("AUTHENTICATED") AccessPolicy access,
            List<@NotBlank String> authorities
    ) {
        public EndpointRuleSpec {
            patterns = patterns != null ? List.copyOf(patterns) : List.of();
            methods = methods != null ? List.copyOf(methods) : List.of();
            authorities = authorities != null ? List.copyOf(authorities) : List.of();
        }
    }

    /**
     * Global token lifetime and refresh defaults (overrideable per YAML client profile).
     */
    @Builder
    public record TokenSpec(
            @NotNull @DefaultValue("1h") Duration accessTokenTtl,
            @NotNull @DefaultValue("30d") Duration refreshTokenTtl,
            @NotNull @DefaultValue("1h") Duration idTokenTtl,
            @NotNull @DefaultValue("5m") Duration authorizationCodeTtl,
            @DefaultValue("false") boolean reuseRefreshTokens
    ) {
    }

    /**
     * Signing and verification JWK configuration (supports PEM paths, key rotation, and ephemeral dev keys).
     */
    @Builder
    public record JwkSpec(
            @NotBlank String keyId,
            @DefaultValue("") String publicKeyPath,
            @DefaultValue("") String privateKeyPath,
            @DefaultValue("false") boolean allowEphemeral,
            List<@Valid VerificationKeySpec> additionalVerificationKeys
    ) {
        public JwkSpec {
            if (keyId == null || keyId.isBlank()) {
                keyId = UUID.randomUUID().toString();
            }
            additionalVerificationKeys = additionalVerificationKeys != null
                    ? List.copyOf(additionalVerificationKeys)
                    : List.of();
        }

        private static boolean hasText(String value) {
            return value != null && !value.isBlank();
        }

        public boolean hasPemPaths() {
            return hasText(publicKeyPath) && hasText(privateKeyPath);
        }

        public boolean isPartial() {
            return hasText(publicKeyPath) != hasText(privateKeyPath);
        }
    }

    @Builder
    public record VerificationKeySpec(
            @NotBlank String keyId,
            @NotBlank String publicKeyPath
    ) {
    }

    /**
     * Resource server audience declaration and allowed scopes/prefixes.
     */
    @Builder
    public record ResourceServerSpec(
            @DefaultValue("") String scopePrefix,
            List<@NotBlank String> allowedScopes,
            @DefaultValue("") String description
    ) {
        public ResourceServerSpec {
            scopePrefix = scopePrefix != null ? scopePrefix : "";
            allowedScopes = allowedScopes != null ? List.copyOf(allowedScopes) : List.of();
            description = description != null ? description : "";
        }
    }

    /**
     * Reusable YAML client profile template governing grant types, auth methods, PKCE, and TTLs.
     */
    @Builder
    public record ClientProfileSpec(
            List<@NotBlank String> grantTypes,
            List<@NotBlank String> authenticationMethods,
            @DefaultValue("true") boolean requireProofKey,
            @DefaultValue("false") boolean requireAuthorizationConsent,
            Duration accessTokenTtl,
            Duration refreshTokenTtl,
            Boolean reuseRefreshTokens,
            List<@NotBlank String> defaultScopes,
            List<@NotBlank String> allowedScopes
    ) {
        public ClientProfileSpec {
            grantTypes = grantTypes != null ? List.copyOf(grantTypes) : List.of(ConnectConstants.GRANT_CLIENT_CREDENTIALS);
            authenticationMethods = authenticationMethods != null
                    ? List.copyOf(authenticationMethods)
                    : List.of(ConnectConstants.AUTH_CLIENT_SECRET_BASIC, ConnectConstants.AUTH_CLIENT_SECRET_POST);
            defaultScopes = defaultScopes != null ? List.copyOf(defaultScopes) : List.of();
            allowedScopes = allowedScopes != null ? List.copyOf(allowedScopes) : List.of();
        }
    }

    public enum RegistrationMode {
        OPEN,
        INITIAL_ACCESS_TOKEN,
        ADMIN_JWT
    }

    /**
     * Policy governing dynamic server/client registration and optional seed clients.
     */
    @Builder
    public record RegistrationSpec(
            @DefaultValue("true") boolean enabled,
            @NotNull @DefaultValue("INITIAL_ACCESS_TOKEN") RegistrationMode mode,
            @DefaultValue("") String initialAccessToken,
            @NotBlank @DefaultValue("client.create") String requiredScope,
            @NotBlank @DefaultValue(ConnectConstants.DEFAULT_PROFILE_NAME) String defaultProfile,
            @DefaultValue("false") boolean allowOverwrite,
            @Min(16) @DefaultValue("32") int defaultSecretByteLength,
            @Min(1) @DefaultValue("10") int maxRedirectUris,
            @DefaultValue("false") boolean allowWildcardRedirectUris,
            List<@NotBlank String> allowedGrantTypes,
            Map<@NotBlank String, @Valid SeedClientSpec> seedClients
    ) {
        public RegistrationSpec {
            initialAccessToken = initialAccessToken != null ? initialAccessToken : "";
            allowedGrantTypes = allowedGrantTypes != null && !allowedGrantTypes.isEmpty()
                    ? List.copyOf(allowedGrantTypes)
                    : List.of(
                            ConnectConstants.GRANT_CLIENT_CREDENTIALS,
                            ConnectConstants.GRANT_AUTHORIZATION_CODE,
                            ConnectConstants.GRANT_REFRESH_TOKEN
                    );
            seedClients = seedClients != null ? Map.copyOf(seedClients) : Map.of();
        }
    }

    /**
     * Optional bootstrap client definition (empty by default so clients register dynamically first).
     */
    @Builder
    public record SeedClientSpec(
            @NotBlank String clientSecret,
            @NotBlank @DefaultValue(ConnectConstants.DEFAULT_TENANT_ID) String tenantId,
            @DefaultValue("") String profile,
            List<@NotBlank String> audiences,
            List<@NotBlank String> scopes,
            List<@NotBlank String> roles,
            List<@NotBlank String> grantTypes,
            List<@NotBlank String> authenticationMethods,
            List<@NotBlank String> redirectUris,
            List<@NotBlank String> postLogoutRedirectUris
    ) {
        public SeedClientSpec {
            profile = profile != null ? profile : "";
            audiences = audiences != null ? List.copyOf(audiences) : List.of();
            scopes = scopes != null ? List.copyOf(scopes) : List.of();
            roles = roles != null ? List.copyOf(roles) : List.of();
            grantTypes = grantTypes != null ? List.copyOf(grantTypes) : List.of();
            authenticationMethods = authenticationMethods != null ? List.copyOf(authenticationMethods) : List.of();
            redirectUris = redirectUris != null ? List.copyOf(redirectUris) : List.of();
            postLogoutRedirectUris = postLogoutRedirectUris != null ? List.copyOf(postLogoutRedirectUris) : List.of();
        }
    }

    /**
     * OIDC authentication, user registration policy, and claim mapping configuration.
     */
    @Builder
    public record OidcSpec(
            @DefaultValue("true") boolean enabled,
            @NotBlank @DefaultValue(ConnectConstants.DEFAULT_LOGIN_PATH) String loginPath,
            @DefaultValue("true") boolean selfRegistrationEnabled,
            @DefaultValue("false") boolean consentRequired,
            @DefaultValue("true") boolean includeRolesClaim,
            @DefaultValue("true") boolean includeTenantClaim,
            Map<@NotBlank String, @Valid OidcUserSpec> users
    ) {
        public OidcSpec {
            users = users != null ? Map.copyOf(users) : Map.of();
        }
    }

    @Builder
    public record OidcUserSpec(
            @NotBlank String password,
            @NotBlank @DefaultValue(ConnectConstants.DEFAULT_TENANT_ID) String tenantId,
            @DefaultValue("") String email,
            @DefaultValue("true") boolean emailVerified,
            @DefaultValue("") String fullName,
            List<@NotBlank String> roles,
            @DefaultValue("true") boolean enabled
    ) {
        public OidcUserSpec {
            email = email != null ? email : "";
            fullName = fullName != null ? fullName : "";
            roles = roles != null ? List.copyOf(roles) : List.of(ConnectConstants.DEFAULT_USER_ROLE);
        }
    }

    @Builder
    public record CacheSpec(
            @NotNull @DefaultValue("5m") Duration clientCatalogTtl,
            @Min(100) @DefaultValue("10000") int maxClientEntries
    ) {
    }
}
