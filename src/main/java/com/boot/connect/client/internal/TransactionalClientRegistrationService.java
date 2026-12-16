package com.boot.connect.client.internal;

import com.boot.connect.client.api.ClientRegisteredEvent;
import com.boot.connect.client.api.ClientRegistrationCommand;
import com.boot.connect.client.api.ClientRegistrationPort;
import com.boot.connect.client.api.ClientRegistrationResult;
import com.boot.connect.client.api.ClientRevokedEvent;
import com.boot.connect.client.api.RegisteredClientDescriptor;
import com.boot.connect.shared.api.ClientAlreadyExistsException;
import com.boot.connect.shared.api.ClientNotFoundException;
import com.boot.connect.shared.api.ConnectProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Concurrency-safe, transactional implementation of {@link ClientRegistrationPort}.
 * <p>
 * Acquires a striped {@link java.util.concurrent.locks.ReentrantLock} outside the database transaction
 * so concurrent registrations for the same {@code client_id} observe committed state cleanly.
 */
@Service
@RequiredArgsConstructor
class TransactionalClientRegistrationService implements ClientRegistrationPort {

    private final ConnectProperties properties;
    private final ClientLockManager lockManager;
    private final ClientPolicyResolver policyResolver;
    private final List<ClientPolicyValidator> validators;
    private final RegisteredClientMapper mapper;
    private final StatusAwareRegisteredClientRepository clientRepository;
    private final ConfiguredClientCatalog clientCatalog;
    private final PasswordEncoder passwordEncoder;
    private final TransactionTemplate transactionTemplate;
    private final ApplicationEventPublisher eventPublisher;

    @Override
    public ClientRegistrationResult register(ClientRegistrationCommand command) {
        ResolvedClientPolicy policy = policyResolver.resolve(command, properties);
        validators.forEach(validator -> validator.validate(policy, properties));
        ClientRegistrationResult result = lockManager.executeWithLock(policy.clientId(), () ->
                transactionTemplate.execute(_ -> persistAtomically(policy))
        );
        clientCatalog.evict(policy.clientId());
        eventPublisher.publishEvent(ClientRegisteredEvent.builder()
                .clientId(result.descriptor().clientId())
                .profileName(result.descriptor().profileName())
                .tenantId(result.descriptor().tenantId())
                .audiences(result.descriptor().audiences())
                .grantTypes(result.descriptor().grantTypes())
                .timestamp(Instant.now())
                .build());
        return result;
    }

    @Override
    public RegisteredClientDescriptor getRegistration(String clientId) {
        return clientCatalog.findByClientId(clientId)
                .filter(RegisteredClientDescriptor::isActive)
                .orElseThrow(() -> new ClientNotFoundException(clientId));
    }

    @Override
    public List<RegisteredClientDescriptor> listActiveRegistrations() {
        return clientCatalog.findAllActive();
    }

    @Override
    public void revoke(String clientId) {
        lockManager.executeWithLock(clientId, () -> {
            transactionTemplate.executeWithoutResult(_ -> clientCatalog.revokeClientPolicy(clientId));
            return null;
        });
        clientCatalog.evict(clientId);
        eventPublisher.publishEvent(ClientRevokedEvent.builder()
                .clientId(clientId)
                .timestamp(Instant.now())
                .build());
    }

    private ClientRegistrationResult persistAtomically(ResolvedClientPolicy policy) {
        Optional<RegisteredClientDescriptor> existingPolicy = clientCatalog.findFreshByClientId(policy.clientId());
        RegisteredClient existingSpringClient = clientRepository.findPersistedByClientId(policy.clientId());
        boolean exists = existingPolicy.isPresent() || existingSpringClient != null;
        boolean canOverwrite = properties.registration().allowOverwrite() && policy.overwriteRequested();
        if (exists && !canOverwrite) throw new ClientAlreadyExistsException(policy.clientId());
        String internalId = existingSpringClient != null ? existingSpringClient.getId() : null;
        RegisteredClientMapper.MappedClient mapped = mapper.map(policy, internalId, properties, passwordEncoder);
        try {
            clientRepository.save(mapped.registeredClient());
        } catch (DuplicateKeyException ex) {
            throw new ClientAlreadyExistsException(policy.clientId());
        }
        RegisteredClientDescriptor descriptor = existingPolicy.isPresent()
                ? clientCatalog.updateClientPolicy(policy, existingPolicy.get().version())
                : clientCatalog.insertClientPolicy(policy);
        return ClientRegistrationResult.builder()
                .descriptor(descriptor)
                .rawClientSecret(mapped.rawClientSecret())
                .clientIdIssuedAt(mapped.issuedAt())
                .authenticationMethods(policy.authenticationMethods())
                .redirectUris(policy.redirectUris())
                .postLogoutRedirectUris(policy.postLogoutRedirectUris())
                .requireProofKey(policy.requireProofKey())
                .requireAuthorizationConsent(policy.requireAuthorizationConsent())
                .build();
    }
}
