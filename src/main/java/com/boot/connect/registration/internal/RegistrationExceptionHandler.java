package com.boot.connect.registration.internal;

import com.boot.connect.shared.api.ClientAlreadyExistsException;
import com.boot.connect.shared.api.ClientNotFoundException;
import com.boot.connect.shared.api.ClientPolicyViolationException;
import com.boot.connect.shared.api.ConnectConstants;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/**
 * Translates domain registration exceptions into OAuth2-style JSON error responses.
 */
@RestControllerAdvice(assignableTypes = ClientRegistrationController.class)
class RegistrationExceptionHandler {

    @ExceptionHandler(ClientAlreadyExistsException.class)
    ResponseEntity<Map<String, String>> handleConflict(ClientAlreadyExistsException ex) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(Map.of(ConnectConstants.ERROR_FIELD, ex.getErrorCode(), ConnectConstants.ERROR_DESCRIPTION_FIELD, ex.getMessage()));
    }

    @ExceptionHandler(ClientPolicyViolationException.class)
    ResponseEntity<Map<String, String>> handlePolicyViolation(ClientPolicyViolationException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of(ConnectConstants.ERROR_FIELD, ex.getErrorCode(), ConnectConstants.ERROR_DESCRIPTION_FIELD, ex.getMessage()));
    }

    @ExceptionHandler(ClientNotFoundException.class)
    ResponseEntity<Map<String, String>> handleNotFound(ClientNotFoundException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(Map.of(ConnectConstants.ERROR_FIELD, ex.getErrorCode(), ConnectConstants.ERROR_DESCRIPTION_FIELD, ex.getMessage()));
    }

    @ExceptionHandler(AccessDeniedException.class)
    ResponseEntity<Map<String, String>> handleAccessDenied(AccessDeniedException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(Map.of(ConnectConstants.ERROR_FIELD, ConnectConstants.ERROR_INSUFFICIENT_SCOPE, ConnectConstants.ERROR_DESCRIPTION_FIELD, ex.getMessage()));
    }
}
