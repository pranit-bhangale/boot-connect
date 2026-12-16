package com.boot.connect.client.internal;

import com.boot.connect.client.api.ClientCatalogPort;
import com.boot.connect.client.api.ClientRegisteredEvent;
import com.boot.connect.client.api.ClientRevokedEvent;
import com.boot.connect.client.api.RegisteredClientDescriptor;
import com.boot.connect.shared.api.ClientAlreadyExistsException;
import com.boot.connect.shared.api.ClientNotFoundException;
import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.ConnectProperties.ResourceServerSpec;
import lombok.Builder;
import org.springframework.context.event.EventListener;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * PostgreSQL-backed {@link ClientCatalogPort} with thread-safe TTL caching and optimistic concurrency control.
 */
@Service
class ConfiguredClientCatalog implements ClientCatalogPort {

    private static final String SELECT_POLICY_SQL = """
            SELECT client_id, client_name, profile_name, tenant_id, audiences, scopes, roles, grant_types, status, version
            FROM boot_oauth2_client_policy
            WHERE client_id = ?
            """;

    private static final String SELECT_ACTIVE_POLICIES_SQL = """
            SELECT client_id, client_name, profile_name, tenant_id, audiences, scopes, roles, grant_types, status, version
            FROM boot_oauth2_client_policy
            WHERE status = 'ACTIVE'
            ORDER BY created_at DESC
            """;

    private static final String UPDATE_RESOURCE_SERVER_SQL = """
            UPDATE boot_oauth2_resource_server
            SET scope_prefix = ?, allowed_scopes = ?, description = ?, updated_at = CURRENT_TIMESTAMP
            WHERE resource_server_id = ?
            """;

    private static final String INSERT_RESOURCE_SERVER_SQL = """
            INSERT INTO boot_oauth2_resource_server
                (resource_server_id, scope_prefix, allowed_scopes, description, updated_at)
            VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
            """;

    private static final String INSERT_CLIENT_POLICY_SQL = """
            INSERT INTO boot_oauth2_client_policy
                (client_id, client_name, profile_name, tenant_id, audiences, scopes, roles, grant_types, status, version, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            """;

    private static final String UPDATE_CLIENT_POLICY_SQL = """
            UPDATE boot_oauth2_client_policy
            SET client_name = ?, profile_name = ?, tenant_id = ?, audiences = ?, scopes = ?, roles = ?,
                grant_types = ?, status = 'ACTIVE', version = version + 1, updated_at = CURRENT_TIMESTAMP
            WHERE client_id = ? AND version = ?
            """;

    private static final String REVOKE_CLIENT_POLICY_SQL = """
            UPDATE boot_oauth2_client_policy
            SET status = 'REVOKED', version = version + 1, updated_at = CURRENT_TIMESTAMP
            WHERE client_id = ? AND status <> 'REVOKED'
            """;

    private final JdbcOperations jdbcOperations;
    private final ConnectProperties properties;
    private final ConcurrentHashMap<String, CacheEntry> cache = new ConcurrentHashMap<>();

    ConfiguredClientCatalog(JdbcOperations jdbcOperations, ConnectProperties properties) {
        this.jdbcOperations = jdbcOperations;
        this.properties = properties;
    }

    @EventListener
    void onClientRegistered(ClientRegisteredEvent event) {
        evict(event.clientId());
    }

    @EventListener
    void onClientRevoked(ClientRevokedEvent event) {
        evict(event.clientId());
    }

    Optional<RegisteredClientDescriptor> findFreshByClientId(String clientId) {
        evict(clientId);
        return loadFromDatabase(clientId);
    }

    private Optional<RegisteredClientDescriptor> loadFromDatabase(String clientId) {
        List<RegisteredClientDescriptor> results = jdbcOperations.query(
                SELECT_POLICY_SQL, ConfiguredClientCatalog::mapDescriptor, clientId
        );
        return results.isEmpty() ? Optional.empty() : Optional.of(results.getFirst());
    }

    private static RegisteredClientDescriptor mapDescriptor(ResultSet rs, int rowNum) throws SQLException {
        return RegisteredClientDescriptor.builder()
                .clientId(rs.getString("client_id"))
                .clientName(rs.getString("client_name"))
                .profileName(rs.getString("profile_name"))
                .tenantId(rs.getString("tenant_id"))
                .audiences(parseCsv(rs.getString("audiences")))
                .scopes(parseCsv(rs.getString("scopes")))
                .roles(parseCsv(rs.getString("roles")))
                .grantTypes(parseCsv(rs.getString("grant_types")))
                .status(rs.getString("status"))
                .version(rs.getLong("version"))
                .build();
    }

    private static List<String> parseCsv(String raw) {
        if (raw == null || raw.isBlank()) return List.of();
        return List.copyOf(StringUtils.commaDelimitedListToSet(raw));
    }

    void upsertResourceServer(String resourceServerId, ResourceServerSpec spec) {
        String allowedScopes = String.join(",", spec.allowedScopes());
        int updated = jdbcOperations.update(
                UPDATE_RESOURCE_SERVER_SQL,
                spec.scopePrefix(),
                allowedScopes,
                spec.description(),
                resourceServerId
        );
        if (updated == 0) {
            try {
                jdbcOperations.update(
                        INSERT_RESOURCE_SERVER_SQL,
                        resourceServerId,
                        spec.scopePrefix(),
                        allowedScopes,
                        spec.description()
                );
            } catch (DuplicateKeyException race) {
                jdbcOperations.update(
                        UPDATE_RESOURCE_SERVER_SQL,
                        spec.scopePrefix(),
                        allowedScopes,
                        spec.description(),
                        resourceServerId
                );
            }
        }
    }    @Override
    public Optional<RegisteredClientDescriptor> findByClientId(String clientId) {
        if (clientId == null || clientId.isBlank()) return Optional.empty();
        Instant now = Instant.now();
        CacheEntry cached = cache.get(clientId);
        if (cached != null && cached.expiresAt().isAfter(now)) return Optional.ofNullable(cached.descriptor());
        RegisteredClientDescriptor loaded = loadFromDatabase(clientId).orElse(null);
        cacheResult(clientId, loaded, now);
        return Optional.ofNullable(loaded);
    }

    RegisteredClientDescriptor insertClientPolicy(ResolvedClientPolicy policy) {
        try {
            jdbcOperations.update(
                    INSERT_CLIENT_POLICY_SQL,
                    policy.clientId(),
                    policy.clientName(),
                    policy.profileName(),
                    policy.tenantId(),
                    String.join(",", policy.audiences()),
                    String.join(",", policy.scopes()),
                    String.join(",", policy.roles()),
                    String.join(",", policy.grantTypes())
            );
        } catch (DuplicateKeyException ex) {
            throw new ClientAlreadyExistsException(policy.clientId());
        }
        return loadFromDatabase(policy.clientId())
                .orElseThrow(() -> new IllegalStateException("Failed to reload inserted client policy"));
    }

    RegisteredClientDescriptor updateClientPolicy(ResolvedClientPolicy policy, long expectedVersion) {
        int updated = jdbcOperations.update(
                UPDATE_CLIENT_POLICY_SQL,
                policy.clientName(),
                policy.profileName(),
                policy.tenantId(),
                String.join(",", policy.audiences()),
                String.join(",", policy.scopes()),
                String.join(",", policy.roles()),
                String.join(",", policy.grantTypes()),
                policy.clientId(),
                expectedVersion
        );
        if (updated == 0) {
            throw new ClientAlreadyExistsException(policy.clientId());
        }
        return loadFromDatabase(policy.clientId())
                .orElseThrow(() -> new IllegalStateException("Failed to reload updated client policy"));
    }

    void revokeClientPolicy(String clientId) {
        int updated = jdbcOperations.update(REVOKE_CLIENT_POLICY_SQL, clientId);
        if (updated == 0 && loadFromDatabase(clientId).isEmpty()) {
            throw new ClientNotFoundException(clientId);
        }
    }

    @Builder
    private record CacheEntry(RegisteredClientDescriptor descriptor, Instant expiresAt) {
    }



    @Override
    public List<RegisteredClientDescriptor> findAllActive() {
        return jdbcOperations.query(SELECT_ACTIVE_POLICIES_SQL, ConfiguredClientCatalog::mapDescriptor);
    }


    @Override
    public boolean isClientActive(String clientId) {
        return findByClientId(clientId).map(RegisteredClientDescriptor::isActive).orElse(false);
    }


    @Override
    public void evict(String clientId) {
        if (clientId != null) {
            cache.remove(clientId);
        }
    }


    private void cacheResult(String clientId, RegisteredClientDescriptor descriptor, Instant now) {
        if (cache.size() >= properties.cache().maxClientEntries()) {
            cache.clear();
        }
        Instant expiresAt = now.plus(properties.cache().clientCatalogTtl());
        cache.put(clientId, CacheEntry.builder()
                .descriptor(descriptor)
                .expiresAt(expiresAt)
                .build());
    }


}
