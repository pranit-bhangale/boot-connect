package com.boot.connect.identity.api;

import java.util.Optional;

/**
 * Port for self-service user registration and password recovery.
 */
public interface UserRegistrationPort {

    UserIdentityDescriptor register(UserRegistrationCommand command);

    Optional<UserIdentityDescriptor> findProfile(String tenantId, String username);

    PasswordResetResult requestPasswordReset(String tenantId, String usernameOrEmail);
}
