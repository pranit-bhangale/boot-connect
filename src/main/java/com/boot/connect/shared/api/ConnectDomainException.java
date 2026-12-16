package com.boot.connect.shared.api;

import lombok.Getter;

/**
 * Base exception for authorization-server domain and policy errors.
 */
@Getter
public abstract class ConnectDomainException extends RuntimeException {

    private final String errorCode;

    protected ConnectDomainException(String errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }
}
