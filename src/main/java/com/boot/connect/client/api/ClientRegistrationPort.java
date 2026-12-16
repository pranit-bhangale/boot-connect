package com.boot.connect.client.api;

import java.util.List;

/**
 * Port handling transactional, concurrency-safe registration and lifecycle management of OAuth2/OIDC clients.
 */
public interface ClientRegistrationPort {

    ClientRegistrationResult register(ClientRegistrationCommand command);

    RegisteredClientDescriptor getRegistration(String clientId);

    List<RegisteredClientDescriptor> listActiveRegistrations();

    void revoke(String clientId);
}
