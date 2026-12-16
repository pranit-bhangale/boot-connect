package com.boot.connect.token.internal;

import com.boot.connect.shared.api.ConnectProperties.JwkSpec;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Generates an ephemeral RSA-2048 keypair when explicitly enabled via {@code boot.connect.jwk.allow-ephemeral}.
 */
@Slf4j
@Order(3)
@Component
class EphemeralKeySource implements KeySourceStrategy {

    @Override
    public boolean supports(JwkSpec jwk) {
        return jwk == null || jwk.allowEphemeral();
    }

    @Override
    public RSAKey load(JwkSpec jwk) {
        String keyId = jwk != null ? jwk.keyId() : TokenConstants.DEFAULT_EPHEMERAL_KEY_ID;
        log.warn("[AUTH-JWK] [EPHEMERAL] No .pem key paths configured under boot.connect.jwk; generating ephemeral RSA-{} keypair (keyId={}).",
                TokenConstants.EPHEMERAL_RSA_KEY_BITS, keyId);
        try {
            return new RSAKeyGenerator(TokenConstants.EPHEMERAL_RSA_KEY_BITS)
                    .keyID(keyId)
                    .generate();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed to generate RSA signing key", ex);
        }
    }
}
