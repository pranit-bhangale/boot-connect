package com.boot.connect.shared.api;

/**
 * Raised when attempting to register a client_id that already exists and overwrite is disabled.
 */
public class ClientAlreadyExistsException extends ConnectDomainException {

    public ClientAlreadyExistsException(String clientId) {
        super(ConnectConstants.ERROR_CLIENT_ALREADY_EXISTS, "OAuth2 client '%s' is already registered".formatted(clientId));
    }
}
