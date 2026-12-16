package com.boot.connect.security.internal;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.core.annotation.Order;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.stereotype.Component;

/**
 * Default JWT bearer authentication strategy delegating to Spring Security's {@link JwtAuthenticationProvider}.
 */
@Order(100)
@Component
class JwtBearerAuthStrategy implements BearerAuthenticationStrategy {

    private final JwtAuthenticationProvider jwtProvider;

    JwtBearerAuthStrategy(JwtDecoder jwtDecoder) {
        this.jwtProvider = new JwtAuthenticationProvider(jwtDecoder);
    }

    @Override
    public boolean supports(HttpServletRequest request, BearerTokenAuthenticationToken token) {
        return true;
    }

    @Override
    public Authentication authenticate(BearerTokenAuthenticationToken token) {
        return jwtProvider.authenticate(token);
    }
}
