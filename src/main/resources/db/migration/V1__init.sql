CREATE TABLE IF NOT EXISTS oauth2_registered_client (
    id varchar(100) NOT NULL,
    client_id varchar(100) NOT NULL,
    client_id_issued_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret varchar(200) DEFAULT NULL,
    client_secret_expires_at timestamp with time zone DEFAULT NULL,
    client_name varchar(200) NOT NULL,
    client_authentication_methods varchar(1000) NOT NULL,
    authorization_grant_types varchar(1000) NOT NULL,
    redirect_uris varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris varchar(1000) DEFAULT NULL,
    scopes varchar(1000) NOT NULL,
    client_settings varchar(2000) NOT NULL,
    token_settings varchar(2000) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_oauth2_registered_client_id UNIQUE (client_id),
    CONSTRAINT chk_oauth2_registered_client_id_nonempty CHECK (char_length(trim(client_id)) > 0),
    CONSTRAINT chk_oauth2_registered_client_name_nonempty CHECK (char_length(trim(client_name)) > 0)
);

CREATE INDEX IF NOT EXISTS idx_oauth2_registered_client_name
    ON oauth2_registered_client (client_name);

CREATE TABLE IF NOT EXISTS oauth2_authorization (
    id varchar(100) NOT NULL,
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorization_grant_type varchar(100) NOT NULL,
    authorized_scopes varchar(1000) DEFAULT NULL,
    attributes text DEFAULT NULL,
    state varchar(500) DEFAULT NULL,
    authorization_code_value text DEFAULT NULL,
    authorization_code_issued_at timestamp with time zone DEFAULT NULL,
    authorization_code_expires_at timestamp with time zone DEFAULT NULL,
    authorization_code_metadata text DEFAULT NULL,
    access_token_value text DEFAULT NULL,
    access_token_issued_at timestamp with time zone DEFAULT NULL,
    access_token_expires_at timestamp with time zone DEFAULT NULL,
    access_token_metadata text DEFAULT NULL,
    access_token_type varchar(100) DEFAULT NULL,
    access_token_scopes varchar(1000) DEFAULT NULL,
    oidc_id_token_value text DEFAULT NULL,
    oidc_id_token_issued_at timestamp with time zone DEFAULT NULL,
    oidc_id_token_expires_at timestamp with time zone DEFAULT NULL,
    oidc_id_token_metadata text DEFAULT NULL,
    refresh_token_value text DEFAULT NULL,
    refresh_token_issued_at timestamp with time zone DEFAULT NULL,
    refresh_token_expires_at timestamp with time zone DEFAULT NULL,
    refresh_token_metadata text DEFAULT NULL,
    user_code_value text DEFAULT NULL,
    user_code_issued_at timestamp with time zone DEFAULT NULL,
    user_code_expires_at timestamp with time zone DEFAULT NULL,
    user_code_metadata text DEFAULT NULL,
    device_code_value text DEFAULT NULL,
    device_code_issued_at timestamp with time zone DEFAULT NULL,
    device_code_expires_at timestamp with time zone DEFAULT NULL,
    device_code_metadata text DEFAULT NULL,
    PRIMARY KEY (id),
    CONSTRAINT chk_oauth2_auth_client_nonempty CHECK (char_length(trim(registered_client_id)) > 0),
    CONSTRAINT chk_oauth2_auth_principal_nonempty CHECK (char_length(trim(principal_name)) > 0),
    CONSTRAINT chk_oauth2_auth_grant_nonempty CHECK (char_length(trim(authorization_grant_type)) > 0)
);

CREATE INDEX IF NOT EXISTS idx_oauth2_authorization_client_principal
    ON oauth2_authorization (registered_client_id, principal_name);

CREATE INDEX IF NOT EXISTS idx_oauth2_authorization_state
    ON oauth2_authorization (state);

CREATE INDEX IF NOT EXISTS idx_oauth2_authorization_auth_code
    ON oauth2_authorization (authorization_code_value);

CREATE INDEX IF NOT EXISTS idx_oauth2_authorization_refresh_token
    ON oauth2_authorization (refresh_token_value);

CREATE INDEX IF NOT EXISTS idx_oauth2_authorization_access_token_exp
    ON oauth2_authorization (access_token_expires_at);

CREATE TABLE IF NOT EXISTS oauth2_authorization_consent (
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorities varchar(1000) NOT NULL,
    PRIMARY KEY (registered_client_id, principal_name),
    CONSTRAINT chk_oauth2_consent_authorities_nonempty CHECK (char_length(trim(authorities)) > 0)
);

CREATE TABLE IF NOT EXISTS boot_oauth2_resource_server (
    resource_server_id varchar(100) NOT NULL PRIMARY KEY,
    scope_prefix varchar(64) NOT NULL DEFAULT '',
    allowed_scopes varchar(1000) NOT NULL DEFAULT '',
    description varchar(500) NOT NULL DEFAULT '',
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT chk_boot_rs_id_nonempty CHECK (char_length(trim(resource_server_id)) > 0)
);

CREATE INDEX IF NOT EXISTS idx_boot_rs_updated_at
    ON boot_oauth2_resource_server (updated_at);

CREATE TABLE IF NOT EXISTS boot_oauth2_client_policy (
    client_id varchar(100) NOT NULL PRIMARY KEY,
    client_name varchar(200) NOT NULL DEFAULT '',
    profile_name varchar(100) NOT NULL DEFAULT 'default',
    tenant_id varchar(100) NOT NULL,
    audiences varchar(1000) NOT NULL DEFAULT '',
    scopes varchar(1000) NOT NULL DEFAULT '',
    roles varchar(1000) NOT NULL DEFAULT '',
    grant_types varchar(500) NOT NULL DEFAULT 'client_credentials',
    status varchar(32) NOT NULL DEFAULT 'ACTIVE',
    version bigint NOT NULL DEFAULT 0,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT chk_boot_cp_client_id_nonempty CHECK (char_length(trim(client_id)) > 0),
    CONSTRAINT chk_boot_cp_tenant_id_nonempty CHECK (char_length(trim(tenant_id)) > 0),
    CONSTRAINT chk_boot_cp_profile_nonempty CHECK (char_length(trim(profile_name)) > 0),
    CONSTRAINT chk_boot_cp_status_valid CHECK (status IN ('ACTIVE', 'REVOKED', 'SUSPENDED')),
    CONSTRAINT chk_boot_cp_version_nonneg CHECK (version >= 0)
);

CREATE INDEX IF NOT EXISTS idx_boot_cp_status
    ON boot_oauth2_client_policy (status);

CREATE INDEX IF NOT EXISTS idx_boot_cp_tenant_status
    ON boot_oauth2_client_policy (tenant_id, status);

CREATE INDEX IF NOT EXISTS idx_boot_cp_profile
    ON boot_oauth2_client_policy (profile_name);

CREATE TABLE IF NOT EXISTS boot_oauth2_user (
    id varchar(100) NOT NULL PRIMARY KEY,
    tenant_id varchar(100) NOT NULL,
    username varchar(100) NOT NULL,
    email varchar(255) NOT NULL,
    full_name varchar(200) NOT NULL,
    password_hash varchar(255) NOT NULL,
    roles varchar(1000) NOT NULL DEFAULT 'ROLE_USER',
    email_verified boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL DEFAULT true,
    version bigint NOT NULL DEFAULT 0,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT uq_boot_user_tenant_username UNIQUE (tenant_id, username),
    CONSTRAINT uq_boot_user_tenant_email UNIQUE (tenant_id, email),
    CONSTRAINT chk_boot_user_tenant_nonempty CHECK (char_length(trim(tenant_id)) > 0),
    CONSTRAINT chk_boot_user_username_nonempty CHECK (char_length(trim(username)) > 0),
    CONSTRAINT chk_boot_user_email_nonempty CHECK (char_length(trim(email)) > 0),
    CONSTRAINT chk_boot_user_version_nonneg CHECK (version >= 0)
);

CREATE INDEX IF NOT EXISTS idx_boot_user_tenant_username
    ON boot_oauth2_user (tenant_id, username);

CREATE INDEX IF NOT EXISTS idx_boot_user_username
    ON boot_oauth2_user (username);

CREATE INDEX IF NOT EXISTS idx_boot_user_email
    ON boot_oauth2_user (email);
