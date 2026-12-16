package com.boot.connect.audit.internal;

import com.boot.connect.client.api.ClientRegisteredEvent;
import com.boot.connect.client.api.ClientRevokedEvent;
import com.boot.connect.identity.api.UserRegisteredEvent;
import com.boot.connect.token.api.TokenIssuedEvent;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/**
 * Asynchronous event listener recording OAuth2/OIDC token issuance, client registration,
 * and user registration telemetry on virtual threads.
 */
@Slf4j
@Component
class AuthAuditListener {

    private final MeterRegistry meters;

    AuthAuditListener(MeterRegistry meters) {
        this.meters = meters;
    }

    @Async
    @EventListener
    void onTokenIssued(TokenIssuedEvent event) {
        this.meters.counter(
                AuditConstants.METRIC_TOKENS_ISSUED,
                AuditConstants.TAG_CLIENT, event.clientId(),
                AuditConstants.TAG_GRANT, event.grantType(),
                AuditConstants.TAG_TOKEN_TYPE, event.tokenType()
        ).increment();
        log.info("[AUTH-AUDIT] [TOKEN-ISSUED] client: [{}], principal: [{}], grant: [{}], audience: [{}], scopes: [{}], at: [{}]",
                event.clientId(), event.principalName(), event.grantType(), event.audience(), event.scopes(), event.timestamp());
    }

    @Async
    @EventListener
    void onClientRegistered(ClientRegisteredEvent event) {
        this.meters.counter(
                AuditConstants.METRIC_CLIENTS_REGISTERED,
                AuditConstants.TAG_PROFILE, event.profileName(),
                AuditConstants.TAG_TENANT, event.tenantId()
        ).increment();
        log.info("[AUTH-AUDIT] [CLIENT-REGISTERED] client: [{}], profile: [{}], tenant: [{}], audiences: [{}], grants: [{}], at: [{}]",
                event.clientId(), event.profileName(), event.tenantId(), event.audiences(), event.grantTypes(), event.timestamp());
    }

    @Async
    @EventListener
    void onClientRevoked(ClientRevokedEvent event) {
        this.meters.counter(AuditConstants.METRIC_CLIENTS_REVOKED).increment();
        log.info("[AUTH-AUDIT] [CLIENT-REVOKED] client: [{}], at: [{}]",
                event.clientId(), event.timestamp());
    }

    @Async
    @EventListener
    void onUserRegistered(UserRegisteredEvent event) {
        this.meters.counter(
                AuditConstants.METRIC_USERS_REGISTERED,
                AuditConstants.TAG_TENANT, event.tenantId()
        ).increment();
        log.info("[AUTH-AUDIT] [USER-REGISTERED] tenant: [{}], username: [{}], at: [{}]",
                event.tenantId(), event.username(), event.timestamp());
    }
}
