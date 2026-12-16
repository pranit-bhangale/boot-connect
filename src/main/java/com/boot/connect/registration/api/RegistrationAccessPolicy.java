package com.boot.connect.registration.api;

import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.ConnectProperties.RegistrationMode;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Policy verifier enforcing YAML-configured registration security ({@code OPEN}, {@code INITIAL_ACCESS_TOKEN}, or {@code ADMIN_JWT}).
 */
@Component
public class RegistrationAccessPolicy {

    public static final String INITIAL_ACCESS_AUTHORITY = "ROLE_REGISTRATION_BOOTSTRAP";

    private final ConnectProperties properties;

    public RegistrationAccessPolicy(ConnectProperties properties) {
        this.properties = properties;
    }

    public boolean matchesInitialAccessToken(String rawBearerToken) {
        if (properties.registration().mode() != RegistrationMode.INITIAL_ACCESS_TOKEN) return false;
        String configured = properties.registration().initialAccessToken();
        if (configured == null
                || configured.isBlank()
                || rawBearerToken == null
                || rawBearerToken.isBlank()) return false;
        return MessageDigest.isEqual(
                configured.getBytes(StandardCharsets.UTF_8),
                rawBearerToken.getBytes(StandardCharsets.UTF_8)
        );
    }

    public boolean isAuthorized(Authentication authentication) {
        RegistrationMode mode = properties.registration().mode();
        if (mode == RegistrationMode.OPEN) return true;
        if (authentication == null || !authentication.isAuthenticated()) return false;
        if (hasAuthority(authentication, INITIAL_ACCESS_AUTHORITY)) {
            return mode == RegistrationMode.INITIAL_ACCESS_TOKEN;
        }
        String requiredScopeAuthority = ConnectConstants.SCOPE_PREFIX + properties.registration().requiredScope();
        return hasAuthority(authentication, requiredScopeAuthority);
    }

    private static boolean hasAuthority(Authentication authentication, String expected) {
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            if (expected.equals(authority.getAuthority())) return true;
        }
        return false;
    }
}
