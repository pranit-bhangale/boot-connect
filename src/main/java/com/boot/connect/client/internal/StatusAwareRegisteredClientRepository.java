package com.boot.connect.client.internal;

import com.boot.connect.client.api.ClientCatalogPort;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.NonNull;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

/**
 * Decorator around {@link JdbcRegisteredClientRepository} that enforces client ACTIVE status
 * from {@link ClientCatalogPort} before allowing token issuance or authorization.
 */
@RequiredArgsConstructor
class StatusAwareRegisteredClientRepository implements RegisteredClientRepository {

    private final JdbcRegisteredClientRepository delegate;
    private final ClientCatalogPort clientCatalog;

    @Override
    public void save(@NonNull RegisteredClient registeredClient) {
        delegate.save(registeredClient);
    }

    @Override
    public RegisteredClient findById(@NonNull String id) {
        RegisteredClient client = delegate.findById(id);
        return filterActive(client);
    }

    @Override
    public RegisteredClient findByClientId(@NonNull String clientId) {
        RegisteredClient client = delegate.findByClientId(clientId);
        return filterActive(client);
    }

    private RegisteredClient filterActive(RegisteredClient client) {
        if (client == null) return null;
        return clientCatalog.isClientActive(client.getClientId()) ? client : null;
    }

    RegisteredClient findPersistedByClientId(String clientId) {
        return delegate.findByClientId(clientId);
    }
}
