package com.boot.connect.token.internal;

import com.boot.connect.client.api.RegisteredClientDescriptor;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;

/**
 * Extensible strategy for enriching issued access JWT claims for a registered client.
 */
interface TokenClaimCustomizer {

    void customize(JwtEncodingContext context, RegisteredClientDescriptor descriptor);
}
