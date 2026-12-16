package com.boot.connect.security.internal;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;

/**
 * Strategy interface for authenticating bearer tokens across OAuth2/OIDC, registration, and internal APIs.
 */
interface BearerAuthenticationStrategy {

    boolean supports(HttpServletRequest request, BearerTokenAuthenticationToken token);

    Authentication authenticate(BearerTokenAuthenticationToken token);
}
