package com.boot.connect.security.internal;

import com.boot.connect.registration.api.RegistrationAccessPolicy;
import com.boot.connect.shared.api.ConnectProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.core.annotation.Order;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Authenticates bootstrap registration requests carrying the YAML-configured initial access token.
 */
@Order(1)
@Component
class InitialAccessTokenAuthStrategy implements BearerAuthenticationStrategy {

    private final ConnectProperties properties;
    private final RegistrationAccessPolicy accessPolicy;

    InitialAccessTokenAuthStrategy(ConnectProperties properties, RegistrationAccessPolicy accessPolicy) {
        this.properties = properties;
        this.accessPolicy = accessPolicy;
    }

    @Override
    public boolean supports(HttpServletRequest request, BearerTokenAuthenticationToken token) {
        if (request == null) return false;
        String uri = request.getRequestURI();
        String rfcEndpoint = properties.endpoints().clientRegistrationEndpoint();
        String apiBasePath = properties.security().registrationApiBasePath();
        boolean isRegistrationPath = rfcEndpoint.equals(uri) || uri.startsWith(apiBasePath);
        return isRegistrationPath && accessPolicy.matchesInitialAccessToken(token.getToken());
    }

    @Override
    public Authentication authenticate(BearerTokenAuthenticationToken token) {
        return new PreAuthenticatedAuthenticationToken(
                "registration-bootstrap",
                null,
                List.of(new SimpleGrantedAuthority(RegistrationAccessPolicy.INITIAL_ACCESS_AUTHORITY))
        );
    }
}
