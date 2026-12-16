package com.boot.connect.security.internal;

/**
 * Constants specific to security filter chains, SPA routing, and CSRF handling.
 */
final class SecurityConstants {

    private SecurityConstants() {
    }

    static final String REGISTRATION_BOOTSTRAP_PRINCIPAL = "registration-bootstrap";
    static final String HEADER_TENANT_ID = "X-Tenant-Id";
    static final String PARAM_COMPANY_CODE = "companyCode";
    static final String PARAM_TENANT_ID = "tenantId";

    static final String LOGIN_PROCESSING_URL = "/login";
    static final String CSRF_ENDPOINT = "/csrf";
    static final String INDEX_FORWARD = "forward:/index.html";

    static final String[] SPA_PUBLIC_ROUTES = {
            "/",
            "/index.html",
            "/assets/**",
            "/favicon.ico",
            "/login",
            "/register",
            "/forgot-password",
            "/workspace",
            "/clients",
            "/csrf"
    };

    static final String[] AUTH_PUBLIC_APIS = {
            "/api/v1/auth/config",
            "/api/v1/auth/register",
            "/api/v1/auth/forgot-password",
            "/api/v1/auth/logout"
    };
}
