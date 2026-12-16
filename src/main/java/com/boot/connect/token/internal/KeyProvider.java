package com.boot.connect.token.internal;

import com.nimbusds.jose.jwk.RSAKey;

/**
 * Strategy interface for supplying the RSA signing keypair.
 */
interface KeyProvider {

    RSAKey resolveSigningKey();
}
