package com.boot.connect.shared.api;

import java.util.Set;

/**
 * Centralized protocol, configuration, claim, and policy constants shared across modules.
 */
public final class ConnectConstants {

    private ConnectConstants() {
    }

    public static final String PROPERTIES_PREFIX = "boot.connect";

    public static final String DEFAULT_TENANT_ID = "default";
    public static final String DEFAULT_PROFILE_NAME = "m2m-server";
    public static final String DEFAULT_CLIENT_ROLE = "ROLE_CLIENT";
    public static final String DEFAULT_USER_ROLE = "ROLE_USER";

    public static final String ROLE_PREFIX = "ROLE_";
    public static final String SCOPE_PREFIX = "SCOPE_";

    // Client lifecycle statuses
    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_REVOKED = "REVOKED";
    public static final String STATUS_SUSPENDED = "SUSPENDED";

    // Grant types
    public static final String GRANT_CLIENT_CREDENTIALS = "client_credentials";
    public static final String GRANT_AUTHORIZATION_CODE = "authorization_code";
    public static final String GRANT_REFRESH_TOKEN = "refresh_token";

    // Client authentication methods
    public static final String AUTH_CLIENT_SECRET_BASIC = "client_secret_basic";
    public static final String AUTH_CLIENT_SECRET_POST = "client_secret_post";
    public static final String AUTH_NONE = "none";
    public static final String AUTH_PRIVATE_KEY_JWT = "private_key_jwt";

    public static final Set<String> SUPPORTED_AUTH_METHODS = Set.of(
            AUTH_CLIENT_SECRET_BASIC,
            AUTH_CLIENT_SECRET_POST,
            AUTH_NONE,
            AUTH_PRIVATE_KEY_JWT
    );

    // OIDC standard scopes
    public static final String SCOPE_OPENID = "openid";
    public static final String SCOPE_PROFILE = "profile";
    public static final String SCOPE_EMAIL = "email";
    public static final String SCOPE_ADDRESS = "address";
    public static final String SCOPE_PHONE = "phone";
    public static final String SCOPE_OFFLINE_ACCESS = "offline_access";

    public static final Set<String> OIDC_STANDARD_SCOPES = Set.of(
            SCOPE_OPENID,
            SCOPE_PROFILE,
            SCOPE_EMAIL,
            SCOPE_ADDRESS,
            SCOPE_PHONE,
            SCOPE_OFFLINE_ACCESS
    );

    // JWT / OIDC / Registration claims
    public static final String CLAIM_AZP = "azp";
    public static final String CLAIM_CLIENT_ID = "client_id";
    public static final String CLAIM_TENANT_ID = "tenant_id";
    public static final String CLAIM_ROLES = "roles";
    public static final String CLAIM_PROFILE = "profile";
    public static final String CLAIM_AUDIENCES = "audiences";
    public static final String CLAIM_STATUS = "status";
    public static final String CLAIM_OVERWRITE = "overwrite";
    public static final String CLAIM_POST_LOGOUT_REDIRECT_URIS = "post_logout_redirect_uris";
    public static final String CLAIM_REQUIRE_PROOF_KEY = "require_proof_key";
    public static final String CLAIM_REQUIRE_CONSENT = "require_authorization_consent";
    public static final String CLAIM_PREFERRED_USERNAME = "preferred_username";
    public static final String CLAIM_NAME = "name";
    public static final String CLAIM_EMAIL = "email";
    public static final String CLAIM_EMAIL_VERIFIED = "email_verified";

    // Domain error codes
    public static final String ERROR_CLIENT_ALREADY_EXISTS = "client_already_exists";
    public static final String ERROR_INVALID_CLIENT_METADATA = "invalid_client_metadata";
    public static final String ERROR_INVALID_CLIENT = "invalid_client";
    public static final String ERROR_USER_ALREADY_EXISTS = "user_already_exists";
    public static final String ERROR_SELF_REGISTRATION_DISABLED = "self_registration_disabled";
    public static final String ERROR_INSUFFICIENT_SCOPE = "insufficient_scope";
    public static final String ERROR_FIELD = "error";
    public static final String ERROR_DESCRIPTION_FIELD = "error_description";

    // Default endpoint paths
    public static final String DEFAULT_LOGIN_PATH = "/login";
    public static final String DEFAULT_REGISTRATION_API_PATH = "/api/v1/clients";
    public static final String DEFAULT_AUTH_API_PATH = "/api/v1/auth";
}
