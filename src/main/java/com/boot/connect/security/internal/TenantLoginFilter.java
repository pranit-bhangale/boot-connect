package com.boot.connect.security.internal;

import com.boot.connect.identity.api.TenantLoginContext;
import com.boot.connect.shared.api.ConnectConstants;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.NonNull;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Propagates {@code companyCode} / {@code tenantId} during {@code POST /login} authentication
 * into {@link TenantLoginContext} and records the active tenant on the HTTP session.
 */
class TenantLoginFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, @NonNull HttpServletResponse response, @NonNull FilterChain filterChain
    ) throws ServletException, IOException {
        boolean isLoginPost = HttpMethod.POST.matches(request.getMethod())
                && SecurityConstants.LOGIN_PROCESSING_URL.equals(request.getRequestURI());
        if (!isLoginPost) {
            filterChain.doFilter(request, response);
            return;
        }
        String tenantId = resolveTenantId(request);
        TenantLoginContext.setTenantId(tenantId);
        try {
            filterChain.doFilter(request, response);
            Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
            HttpSession session = request.getSession(false);
            if (session != null && authentication != null && authentication.isAuthenticated()
                    && !(authentication instanceof AnonymousAuthenticationToken)) {
                session.setAttribute("BOOT_CONNECT_TENANT_ID", tenantId);
            }
        } finally {
            TenantLoginContext.clear();
        }
    }

    private static String resolveTenantId(HttpServletRequest request) {
        String companyCode = request.getParameter(SecurityConstants.PARAM_COMPANY_CODE);
        if (companyCode != null && !companyCode.isBlank()) return companyCode.trim();
        String tenantParam = request.getParameter(SecurityConstants.PARAM_TENANT_ID);
        if (tenantParam != null && !tenantParam.isBlank()) return tenantParam.trim();
        String tenantHeader = request.getHeader(SecurityConstants.HEADER_TENANT_ID);
        if (tenantHeader != null && !tenantHeader.isBlank()) return tenantHeader.trim();
        return ConnectConstants.DEFAULT_TENANT_ID;
    }
}
