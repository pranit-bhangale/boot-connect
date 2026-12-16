package com.boot.connect.token.internal;

import com.boot.connect.client.api.RegisteredClientDescriptor;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;

/**
 * Extensible strategy for enriching issued access JWTs and OIDC ID tokens for a registered client.
 */
interface TokenClaimCustomizer {

    boolean supports(JwtEncodingContext context);

    void customize(JwtEncodingContext context, RegisteredClientDescriptor descriptor);
}
