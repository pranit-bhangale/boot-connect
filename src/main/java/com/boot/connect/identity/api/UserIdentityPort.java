package com.boot.connect.identity.api;

import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;

import java.util.Optional;

/**
 * Port exposing user identity lookup and OIDC UserInfo construction.
 */
public interface UserIdentityPort {

    Optional<UserIdentityDescriptor> findByUsername(String username);

    Optional<UserIdentityDescriptor> findByTenantAndUsername(String tenantId, String username);

    OidcUserInfo resolveUserInfo(OidcUserInfoAuthenticationContext context);
}
