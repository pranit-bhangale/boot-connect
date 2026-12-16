package com.boot.connect.shared.api;

/**
 * Raised when a requested client registration cannot be found.
 */
public class ClientNotFoundException extends ConnectDomainException {

    public ClientNotFoundException(String clientId) {
        super(ConnectConstants.ERROR_INVALID_CLIENT, "OAuth2 client '%s' is not registered".formatted(clientId));
    }
}
