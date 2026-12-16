package com.boot.connect.client.api;

import java.util.List;
import java.util.Optional;

/**
 * Port exposing registered client metadata (excluding secrets) for cache-backed lookups.
 */
public interface ClientCatalogPort {

    Optional<RegisteredClientDescriptor> findByClientId(String clientId);

    List<RegisteredClientDescriptor> findAllActive();

    boolean isClientActive(String clientId);

    void evict(String clientId);
}
