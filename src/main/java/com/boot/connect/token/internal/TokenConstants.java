package com.boot.connect.token.internal;

/**
 * Constants for RSA key loading, generation, and JWK configuration.
 */
final class TokenConstants {

    private TokenConstants() {
    }

    static final String KEY_ALGORITHM_RSA = "RSA";
    static final int EPHEMERAL_RSA_KEY_BITS = 2048;
    static final String PEM_EXTENSION = ".pem";
    static final String CLASSPATH_PREFIX = "classpath:";
    static final String DEFAULT_EPHEMERAL_KEY_ID = "boot-connect-rsa-ephemeral";
    static final String PEM_BEGIN_REGEX = "-----BEGIN [^-]+-----";
    static final String PEM_END_REGEX = "-----END [^-]+-----";
}
