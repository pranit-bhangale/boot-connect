package com.boot.connect.shared.api;

/**
 * Raised when a user registration conflicts with an existing username or email in the same tenant.
 */
public class UserAlreadyExistsException extends ConnectDomainException {

    public UserAlreadyExistsException(String tenantId, String username) {
        super(ConnectConstants.ERROR_USER_ALREADY_EXISTS,
                "User '%s' already exists in tenant '%s'".formatted(username, tenantId));
    }
}
