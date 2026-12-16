package com.boot.connect.shared.api;

/**
 * Raised when a requested client registration violates configured YAML policy boundaries.
 */
public class ClientPolicyViolationException extends ConnectDomainException {

    public ClientPolicyViolationException(String message) {
        super(ConnectConstants.ERROR_INVALID_CLIENT_METADATA, message);
    }
}
