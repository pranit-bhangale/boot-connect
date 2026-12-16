package com.boot.connect.identity.internal;

import com.boot.connect.identity.api.UserIdentityDescriptor;
import com.boot.connect.shared.api.ConnectConstants;
import org.springframework.core.annotation.Order;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;

/**
 * PostgreSQL-backed {@link IdentitySourceStrategy} querying {@code boot_oauth2_user}.
 */
@Order(1)
@Component
class JdbcIdentitySource implements IdentitySourceStrategy {

    private static final String SELECT_BY_TENANT_USERNAME_SQL = """
            SELECT tenant_id, username, email, email_verified, full_name, roles, enabled, password_hash
            FROM boot_oauth2_user
            WHERE tenant_id = ? AND username = ?
            """;

    private static final String SELECT_BY_USERNAME_SQL = """
            SELECT tenant_id, username, email, email_verified, full_name, roles, enabled, password_hash
            FROM boot_oauth2_user
            WHERE username = ?
            ORDER BY CASE WHEN tenant_id = ? THEN 0 ELSE 1 END, created_at ASC
            """;

    private final JdbcOperations jdbcOperations;

    JdbcIdentitySource(JdbcOperations jdbcOperations) {
        this.jdbcOperations = jdbcOperations;
    }

    @Override
    public Optional<LoadedUser> loadByTenantAndUsername(String tenantId, String username) {
        if (username == null || username.isBlank()) return Optional.empty();
        List<LoadedUser> results = (tenantId != null && !tenantId.isBlank())
                ? jdbcOperations.query(SELECT_BY_TENANT_USERNAME_SQL, JdbcIdentitySource::mapRow, tenantId.trim(), username.trim())
                : jdbcOperations.query(SELECT_BY_USERNAME_SQL, JdbcIdentitySource::mapRow, username.trim(), ConnectConstants.DEFAULT_TENANT_ID);
        return results.isEmpty() ? Optional.empty() : Optional.of(results.getFirst());
    }

    private static LoadedUser mapRow(ResultSet rs, int rowNum) throws SQLException {
        String rawRoles = rs.getString("roles");
        List<String> roles = (rawRoles == null || rawRoles.isBlank())
                ? List.of(ConnectConstants.DEFAULT_USER_ROLE) : List.copyOf(StringUtils.commaDelimitedListToSet(rawRoles));
        UserIdentityDescriptor descriptor = UserIdentityDescriptor.builder()
                .username(rs.getString("username"))
                .tenantId(rs.getString("tenant_id"))
                .email(rs.getString("email"))
                .emailVerified(rs.getBoolean("email_verified"))
                .fullName(rs.getString("full_name"))
                .roles(roles)
                .enabled(rs.getBoolean("enabled"))
                .build();
        return LoadedUser.builder()
                .descriptor(descriptor)
                .passwordSpec(rs.getString("password_hash"))
                .build();
    }
}
