package com.boot.connect.registration.api;

import com.boot.connect.client.api.ClientRegistrationCommand;
import com.boot.connect.client.api.ClientRegistrationPort;
import com.boot.connect.client.api.ClientRegistrationResult;
import com.boot.connect.client.api.RegisteredClientDescriptor;
import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectDomainException;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2ClientMetadataClaimNames;
import org.springframework.security.oauth2.server.authorization.OAuth2ClientRegistration;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationToken;

import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Spring Security {@link AuthenticationProvider} handling RFC 7591 Dynamic Client Registration
 * ({@code POST /oauth2/register}) through the YAML-policy-enforced {@link ClientRegistrationPort}.
 * <p>
 * Intentionally not registered as a Spring {@code @Bean}/{@code @Component} so it does not suppress
 * Spring Security's auto-configured {@code DaoAuthenticationProvider} for {@link org.springframework.security.core.userdetails.UserDetailsService}.
 */
@RequiredArgsConstructor
public class DynamicClientRegistrationAuthenticationProvider implements AuthenticationProvider {

    private final ClientRegistrationPort registrationPort;
    private final RegistrationAccessPolicy accessPolicy;

    @Override
    public Authentication authenticate(@NonNull Authentication authentication) throws AuthenticationException {
        OAuth2ClientRegistrationAuthenticationToken requestToken = (OAuth2ClientRegistrationAuthenticationToken) authentication;
        Authentication principal = (Authentication) requestToken.getPrincipal();
        if (!accessPolicy.isAuthorized(principal)) {
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    OAuth2ErrorCodes.INSUFFICIENT_SCOPE,
                    "Registration requires valid authorization according to boot.connect.registration.mode",
                    null
            ));
        }
        OAuth2ClientRegistration incoming = requestToken.getClientRegistration();
        ClientRegistrationCommand command = toCommand(incoming);
        ClientRegistrationResult result;
        try {
            result = registrationPort.register(command);
        } catch (ConnectDomainException ex) {
            throw new OAuth2AuthenticationException(new OAuth2Error(ex.getErrorCode(), ex.getMessage(), null));
        }
        OAuth2ClientRegistration responseRegistration = toResponseRegistration(result);
        OAuth2ClientRegistrationAuthenticationToken authenticated = new OAuth2ClientRegistrationAuthenticationToken(principal, responseRegistration);
        authenticated.setAuthenticated(true);
        return authenticated;
    }

    @Override
    public boolean supports(@NonNull Class<?> authentication) {
        return OAuth2ClientRegistrationAuthenticationToken.class.isAssignableFrom(authentication);
    }

    private static ClientRegistrationCommand toCommand(OAuth2ClientRegistration reg) {
        Map<String, Object> claims = reg.getClaims();
        List<String> authMethods = reg.getTokenEndpointAuthenticationMethod() != null
                ? List.of(reg.getTokenEndpointAuthenticationMethod())
                : List.of();
        return ClientRegistrationCommand.builder()
                .clientId(asString(claims.get(OAuth2ClientMetadataClaimNames.CLIENT_ID)))
                .clientName(asString(claims.get(OAuth2ClientMetadataClaimNames.CLIENT_NAME)))
                .clientSecret(asString(claims.get(OAuth2ClientMetadataClaimNames.CLIENT_SECRET)))
                .profileName(asString(claims.get(ConnectConstants.CLAIM_PROFILE)))
                .tenantId(asString(claims.get(ConnectConstants.CLAIM_TENANT_ID)))
                .audiences(asStringList(claims.get(ConnectConstants.CLAIM_AUDIENCES)))
                .scopes(reg.getScopes() != null ? reg.getScopes() : List.of())
                .roles(asStringList(claims.get(ConnectConstants.CLAIM_ROLES)))
                .grantTypes(reg.getGrantTypes() != null ? reg.getGrantTypes() : List.of())
                .authenticationMethods(authMethods)
                .redirectUris(reg.getRedirectUris() != null ? reg.getRedirectUris() : List.of())
                .postLogoutRedirectUris(asStringList(claims.get(ConnectConstants.CLAIM_POST_LOGOUT_REDIRECT_URIS)))
                .requireProofKey(asBoolean(claims.get(ConnectConstants.CLAIM_REQUIRE_PROOF_KEY)))
                .requireAuthorizationConsent(asBoolean(claims.get(ConnectConstants.CLAIM_REQUIRE_CONSENT)))
                .overwriteRequested(Boolean.TRUE.equals(asBoolean(claims.get(ConnectConstants.CLAIM_OVERWRITE))))
                .build();
    }

    private static OAuth2ClientRegistration toResponseRegistration(ClientRegistrationResult result) {
        RegisteredClientDescriptor descriptor = result.descriptor();
        OAuth2ClientRegistration.Builder builder = OAuth2ClientRegistration.builder()
                .clientId(descriptor.clientId())
                .clientIdIssuedAt(result.clientIdIssuedAt())
                .clientName(descriptor.clientName());
        if (result.rawClientSecret() != null) builder.clientSecret(result.rawClientSecret());
        if (!result.authenticationMethods().isEmpty()) {
            builder.tokenEndpointAuthenticationMethod(result.authenticationMethods().getFirst());
        }
        descriptor.grantTypes().forEach(builder::grantType);
        descriptor.scopes().forEach(builder::scope);
        result.redirectUris().forEach(builder::redirectUri);
        builder.claim(ConnectConstants.CLAIM_PROFILE, descriptor.profileName());
        builder.claim(ConnectConstants.CLAIM_TENANT_ID, descriptor.tenantId());
        builder.claim(ConnectConstants.CLAIM_AUDIENCES, descriptor.audiences());
        builder.claim(ConnectConstants.CLAIM_ROLES, descriptor.roles());
        builder.claim(ConnectConstants.CLAIM_STATUS, descriptor.status());
        return builder.build();
    }

    private static String asString(Object value) {
        return value instanceof String s && !s.isBlank() ? s : null;
    }

    private static List<String> asStringList(Object value) {
        if (value instanceof Collection<?> col) {
            return col.stream()
                    .filter(String.class::isInstance)
                    .map(String.class::cast)
                    .toList();
        }
        if (value instanceof String s && !s.isBlank()) return List.of(s.split("[,\\s]+"));
        return List.of();
    }

    private static Boolean asBoolean(Object value) {
        return value instanceof Boolean b ? b : null;
    }
}
