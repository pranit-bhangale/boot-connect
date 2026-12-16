package com.boot.connect.token.internal;

import com.boot.connect.client.api.ClientCatalogPort;
import com.boot.connect.client.api.RegisteredClientDescriptor;
import com.boot.connect.token.api.TokenIssuedEvent;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Objects;

/**
 * Composite {@link OAuth2TokenCustomizer} validating active client registration,
 * delegating claim enrichment to {@link TokenClaimCustomizer} strategies,
 * and publishing {@link TokenIssuedEvent} for asynchronous auditing.
 */
@Component
@RequiredArgsConstructor
class ConnectTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    private final ClientCatalogPort clientCatalog;
    private final List<TokenClaimCustomizer> claimCustomizers;
    private final ApplicationEventPublisher events;

    @Override
    public void customize(JwtEncodingContext context) {
        String clientId = context.getRegisteredClient().getClientId();
        RegisteredClientDescriptor descriptor = this.clientCatalog.findByClientId(clientId)
                .filter(RegisteredClientDescriptor::isActive)
                .orElseThrow(() -> new OAuth2AuthenticationException(
                        new OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT, "Client is not actively registered in the catalog", null)));

        for (TokenClaimCustomizer customizer : claimCustomizers) {
            if (customizer.supports(context)) customizer.customize(context, descriptor);
        }

        if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            String grantType = Objects.requireNonNull(context.getAuthorizationGrantType(),
                    "Authorization grant type must not be null").getValue();
            Authentication principal = context.getPrincipal();
            String principalName = principal != null ? principal.getName() : clientId;
            this.events.publishEvent(TokenIssuedEvent.of(
                    clientId,
                    principalName,
                    context.getTokenType().getValue(),
                    grantType,
                    String.join(",", descriptor.audiences()),
                    context.getAuthorizedScopes()
            ));
        }
    }
}
