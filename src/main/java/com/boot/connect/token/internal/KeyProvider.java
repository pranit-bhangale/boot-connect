package com.boot.connect.token.internal;

import com.nimbusds.jose.jwk.JWKSet;

/**
 * Strategy interface for supplying the server's RSA signing and verification JWK set.
 */
interface KeyProvider {

    JWKSet resolveJwkSet();
}
