package com.boot.connect.token.internal;

import com.boot.connect.shared.api.ConnectProperties.JwkSpec;
import com.nimbusds.jose.jwk.RSAKey;

/**
 * Strategy contract for loading or generating the server's RSA signing key.
 */
interface KeySourceStrategy {

    boolean supports(JwkSpec jwk);

    RSAKey load(JwkSpec jwk);
}
