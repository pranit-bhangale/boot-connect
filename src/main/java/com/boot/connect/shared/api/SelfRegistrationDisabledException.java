package com.boot.connect.shared.api;

/**
 * Raised when self-service user registration is disabled via YAML configuration.
 */
public class SelfRegistrationDisabledException extends ConnectDomainException {

    public SelfRegistrationDisabledException() {
        super(ConnectConstants.ERROR_SELF_REGISTRATION_DISABLED,
                "User self-registration is disabled by server configuration");
    }
}
