package com.boot.connect.registration.internal;

import com.boot.connect.client.api.ClientRegistrationCommand;
import com.boot.connect.client.api.ClientRegistrationPort;
import com.boot.connect.client.api.ClientRegistrationResult;
import com.boot.connect.client.api.RegisteredClientDescriptor;
import com.boot.connect.registration.api.RegistrationAccessPolicy;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Typed REST controller for dynamic server/client registration ({@code /api/v1/clients/**}).
 * Shares the same {@link ClientRegistrationPort} and YAML policy engine as RFC 7591 {@code /oauth2/register}.
 */
@RestController
@RequestMapping("${boot.connect.security.registration-api-base-path:/api/v1/clients}")
@RequiredArgsConstructor
class ClientRegistrationController {

    private final ClientRegistrationPort registrationPort;
    private final RegistrationAccessPolicy accessPolicy;

    @GetMapping
    ResponseEntity<List<RegisteredClientDescriptor>> listRegistrations(Authentication authentication) {
        if (!accessPolicy.isAuthorized(authentication)) {
            throw new AccessDeniedException("Client listing is not authorized");
        }
        return ResponseEntity.ok(registrationPort.listActiveRegistrations());
    }

    @PostMapping("/register")
    ResponseEntity<ServerRegistrationResponse> register(
            @RequestBody ServerRegistrationRequest request, Authentication authentication
    ) {
        if (!accessPolicy.isAuthorized(authentication)) {
            throw new AccessDeniedException("Registration request is not authorized");
        }
        ClientRegistrationCommand command = ClientRegistrationCommand.builder()
                .clientId(request.clientId())
                .clientName(request.clientName())
                .clientSecret(request.clientSecret())
                .profileName(request.profile())
                .tenantId(request.tenantId())
                .audiences(request.audiences())
                .scopes(request.scopes())
                .roles(request.roles())
                .grantTypes(request.grantTypes())
                .authenticationMethods(request.authenticationMethods())
                .redirectUris(request.redirectUris())
                .postLogoutRedirectUris(request.postLogoutRedirectUris())
                .requireProofKey(request.requireProofKey())
                .requireAuthorizationConsent(request.requireAuthorizationConsent())
                .overwriteRequested(Boolean.TRUE.equals(request.overwrite()))
                .build();
        ClientRegistrationResult result = registrationPort.register(command);
        return ResponseEntity.status(HttpStatus.CREATED).body(ServerRegistrationResponse.from(result));
    }

    @GetMapping("/{clientId}")
    ResponseEntity<RegisteredClientDescriptor> getRegistration(@PathVariable String clientId, Authentication authentication) {
        if (!accessPolicy.isAuthorized(authentication)) {
            throw new AccessDeniedException("Client lookup is not authorized");
        }
        return ResponseEntity.ok(registrationPort.getRegistration(clientId));
    }

    @DeleteMapping("/{clientId}")
    ResponseEntity<Void> revokeRegistration(@PathVariable String clientId, Authentication authentication) {
        if (!accessPolicy.isAuthorized(authentication)) {
            throw new AccessDeniedException("Client revocation is not authorized");
        }
        registrationPort.revoke(clientId);
        return ResponseEntity.noContent().build();
    }
}
