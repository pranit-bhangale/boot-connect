package com.boot.connect.identity.internal;

import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.SelfRegistrationDisabledException;
import com.boot.connect.shared.api.UserAlreadyExistsException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/**
 * Translates identity and user-registration exceptions into structured JSON responses.
 */
@RestControllerAdvice(assignableTypes = AuthPortalController.class)
class AuthExceptionHandler {

    @ExceptionHandler(UserAlreadyExistsException.class)
    ResponseEntity<Map<String, String>> handleDuplicateUser(UserAlreadyExistsException ex) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(Map.of(ConnectConstants.ERROR_FIELD, ex.getErrorCode(),
                        ConnectConstants.ERROR_DESCRIPTION_FIELD, ex.getMessage()));
    }

    @ExceptionHandler(SelfRegistrationDisabledException.class)
    ResponseEntity<Map<String, String>> handleDisabled(SelfRegistrationDisabledException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(Map.of(ConnectConstants.ERROR_FIELD, ex.getErrorCode(),
                        ConnectConstants.ERROR_DESCRIPTION_FIELD, ex.getMessage()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<Map<String, String>> handleValidation(IllegalArgumentException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of(ConnectConstants.ERROR_FIELD, "invalid_request",
                        ConnectConstants.ERROR_DESCRIPTION_FIELD, ex.getMessage()));
    }
}
