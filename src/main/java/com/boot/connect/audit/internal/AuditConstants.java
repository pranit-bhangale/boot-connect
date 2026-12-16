package com.boot.connect.audit.internal;

/**
 * Constants for authorization server Micrometer metric names and audit tags.
 */
final class AuditConstants {

    private AuditConstants() {
    }

    static final String METRIC_TOKENS_ISSUED = "boot.connect.tokens.issued";
    static final String METRIC_CLIENTS_REGISTERED = "boot.connect.clients.registered";
    static final String METRIC_CLIENTS_REVOKED = "boot.connect.clients.revoked";
    static final String METRIC_USERS_REGISTERED = "boot.connect.users.registered";

    static final String TAG_CLIENT = "client";
    static final String TAG_GRANT = "grant";
    static final String TAG_TOKEN_TYPE = "token_type";
    static final String TAG_PROFILE = "profile";
    static final String TAG_TENANT = "tenant";
}
