package com.boot.connect.identity.internal;

import com.boot.connect.identity.api.PasswordResetResult;
import com.boot.connect.identity.api.UserIdentityDescriptor;
import com.boot.connect.identity.api.UserIdentityPort;
import com.boot.connect.identity.api.UserRegistrationCommand;
import com.boot.connect.identity.api.UserRegistrationPort;
import com.boot.connect.shared.api.ConnectProperties;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.Builder;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * REST endpoints powering the multi-tenant UI for configuration bootstrap, user self-registration,
 * session inspection, logout, and password recovery.
 */
@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
class AuthPortalController {

    private final ConnectProperties properties;
    private final UserIdentityPort identityPort;
    private final UserRegistrationPort registrationPort;
    private final SecurityContextLogoutHandler logoutHandler = new SecurityContextLogoutHandler();

    @GetMapping("/config")
    ResponseEntity<AuthUiConfigResponse> config() {
        return ResponseEntity.ok(AuthUiConfigResponse.builder()
                .title(properties.ui().title())
                .subtitle(properties.ui().subtitle())
                .requireTenantCode(properties.ui().requireTenantCode())
                .defaultRedirectAfterLogin(properties.ui().defaultRedirectAfterLogin())
                .selfRegistrationEnabled(properties.oidc().selfRegistrationEnabled())
                .registrationEnabled(properties.registration().enabled())
                .registrationMode(properties.registration().mode().name())
                .profiles(List.copyOf(properties.profiles().keySet()))
                .resourceServers(List.copyOf(properties.resourceServers().keySet()))
                .issuerUri(properties.issuerUri())
                .build());
    }

    @PostMapping("/register")
    ResponseEntity<UserIdentityDescriptor> register(@RequestBody UserRegistrationRequest request) {
        UserIdentityDescriptor created = registrationPort.register(UserRegistrationCommand.builder()
                .tenantId(request.companyCode())
                .username(request.username())
                .email(request.email())
                .fullName(request.fullName())
                .password(request.password())
                .build());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/me")
    ResponseEntity<UserIdentityDescriptor> me(Authentication authentication, HttpServletRequest request) {
        if (authentication == null || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        String username = authentication.getName();
        HttpSession session = request.getSession(false);
        String sessionTenant = session != null ? (String) session.getAttribute("BOOT_CONNECT_TENANT_ID") : null;

        UserIdentityDescriptor descriptor = identityPort.findByTenantAndUsername(sessionTenant, username)
                .orElseGet(() -> UserIdentityDescriptor.builder()
                        .username(username)
                        .tenantId(sessionTenant != null ? sessionTenant : "default")
                        .roles(authentication.getAuthorities().stream()
                                .map(GrantedAuthority::getAuthority)
                                .toList())
                        .enabled(true)
                        .build());
        return ResponseEntity.ok(descriptor);
    }

    @PostMapping("/logout")
    ResponseEntity<LogoutResponse> logout(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication
    ) {
        logoutHandler.logout(request, response, authentication);
        SecurityContextHolder.clearContext();
        return ResponseEntity.ok(LogoutResponse.builder().loggedOut(true).build());
    }

    @PostMapping("/forgot-password")
    ResponseEntity<PasswordResetResult> forgotPassword(@RequestBody ForgotPasswordRequest request) {
        PasswordResetResult result = registrationPort.requestPasswordReset(
                request.companyCode(),
                request.account()
        );
        return ResponseEntity.accepted().body(result);
    }

    @Builder
    record AuthUiConfigResponse(
            String title,
            String subtitle,
            boolean requireTenantCode,
            String defaultRedirectAfterLogin,
            boolean selfRegistrationEnabled,
            boolean registrationEnabled,
            String registrationMode,
            List<String> profiles,
            List<String> resourceServers,
            String issuerUri
    ) {
    }

    @Builder
    record UserRegistrationRequest(
            String companyCode,
            String username,
            String email,
            String fullName,
            String password
    ) {
    }

    @Builder
    record ForgotPasswordRequest(
            String companyCode,
            String account
    ) {
    }

    @Builder
    record LogoutResponse(boolean loggedOut) {
    }
}
