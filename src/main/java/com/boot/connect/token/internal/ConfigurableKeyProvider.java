package com.boot.connect.token.internal;

import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.ConnectProperties.VerificationKeySpec;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.stereotype.Component;

import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Thread-safe {@link KeyProvider} using double-checked locking with a {@link ReentrantLock}
 * (virtual-thread friendly) and supporting additional public verification keys for rotation.
 */
@Component
class ConfigurableKeyProvider implements KeyProvider {

    private final ConnectProperties properties;
    private final List<KeySourceStrategy> keySources;
    private final ReentrantLock loadLock = new ReentrantLock();
    private volatile JWKSet cachedJwkSet;

    ConfigurableKeyProvider(
            ConnectProperties properties,
            List<KeySourceStrategy> keySources
    ) {
        this.properties = properties;
        this.keySources = keySources;
    }

    @Override
    public JWKSet resolveJwkSet() {
        JWKSet existing = this.cachedJwkSet;
        if (existing != null) return existing;
        loadLock.lock();
        try {
            if (this.cachedJwkSet == null) this.cachedJwkSet = buildJwkSet();
            return this.cachedJwkSet;
        } finally {
            loadLock.unlock();
        }
    }

    private JWKSet buildJwkSet() {
        ConnectProperties.JwkSpec jwk = this.properties.jwk();
        if (jwk != null && jwk.isPartial()) {
            throw new IllegalStateException(
                    "Partial RSA key configuration under boot.connect.jwk: both public and private keys must be provided together.");
        }
        RSAKey primaryKey = this.keySources.stream()
                .filter(source -> source.supports(jwk))
                .findFirst()
                .map(source -> source.load(jwk))
                .orElseThrow(() -> new IllegalStateException(
                        "No RSA signing keys configured under boot.connect.jwk and ephemeral key generation is disabled."));

        List<JWK> keys = new ArrayList<>();
        keys.add(primaryKey);
        if (jwk != null && !jwk.additionalVerificationKeys().isEmpty()) {
            for (VerificationKeySpec extra : jwk.additionalVerificationKeys()) {
                RSAPublicKey extraPublic = KeyLoader.loadPublicKey(extra.publicKeyPath());
                keys.add(new RSAKey.Builder(extraPublic).keyID(extra.keyId()).build());
            }
        }
        return new JWKSet(keys);
    }
}
