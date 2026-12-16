package com.boot.connect.identity.internal;

import com.boot.connect.identity.api.PasswordResetResult;
import com.boot.connect.identity.api.TenantLoginContext;
import com.boot.connect.identity.api.UserIdentityDescriptor;
import com.boot.connect.identity.api.UserIdentityPort;
import com.boot.connect.identity.api.UserRegisteredEvent;
import com.boot.connect.identity.api.UserRegistrationCommand;
import com.boot.connect.identity.api.UserRegistrationPort;
import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.SelfRegistrationDisabledException;
import com.boot.connect.shared.api.UserAlreadyExistsException;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NullMarked;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/**
 * Thread-safe, multi-tenant {@link UserDetailsService}, {@link UserIdentityPort}, and {@link UserRegistrationPort}.
 */
@Slf4j
@Service
class ConnectIdentityService implements UserDetailsService, UserIdentityPort, UserRegistrationPort {

    private static final Pattern ENCODED_PREFIX = Pattern.compile("^\\{[a-zA-Z0-9_-]+}.*");
    private static final int STRIPE_COUNT = 128;

    private static final String INSERT_USER_SQL = """
            INSERT INTO boot_oauth2_user
                (id, tenant_id, username, email, full_name, password_hash, roles, email_verified, enabled, version, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, false, true, 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            """;

    private final List<IdentitySourceStrategy> identitySources;
    private final PasswordEncoder passwordEncoder;
    private final ConnectProperties properties;
    private final JdbcOperations jdbcOperations;
    private final TransactionTemplate transactionTemplate;
    private final ApplicationEventPublisher eventPublisher;
    private final ConcurrentHashMap<String, String> encodedPasswordCache = new ConcurrentHashMap<>();
    private final ReentrantLock[] registrationLocks = new ReentrantLock[STRIPE_COUNT];

    ConnectIdentityService(
            List<IdentitySourceStrategy> identitySources,
            PasswordEncoder passwordEncoder,
            ConnectProperties properties,
            JdbcOperations jdbcOperations,
            TransactionTemplate transactionTemplate,
            ApplicationEventPublisher eventPublisher
    ) {
        this.identitySources = identitySources;
        this.passwordEncoder = passwordEncoder;
        this.properties = properties;
        this.jdbcOperations = jdbcOperations;
        this.transactionTemplate = transactionTemplate;
        this.eventPublisher = eventPublisher;
        for (int i = 0; i < STRIPE_COUNT; i++) {
            registrationLocks[i] = new ReentrantLock();
        }
    }

    @Override
    public @NullMarked UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        String tenantId = TenantLoginContext.getTenantId();
        IdentitySourceStrategy.LoadedUser loaded = findLoadedUser(tenantId, username)
                .orElseThrow(() -> new UsernameNotFoundException("User '%s' not found".formatted(username)));
        UserIdentityDescriptor descriptor = loaded.descriptor();
        String encodedPassword = resolveEncodedPassword(descriptor.tenantId() + ":" + username, loaded.passwordSpec());
        List<SimpleGrantedAuthority> authorities = descriptor.roles()
                .stream()
                .map(SimpleGrantedAuthority::new)
                .toList();
        return User.withUsername(descriptor.username())
                .password(encodedPassword)
                .disabled(!descriptor.enabled())
                .authorities(authorities)
                .build();
    }

    private Optional<IdentitySourceStrategy.LoadedUser> findLoadedUser(String tenantId, String username) {
        if (username == null || username.isBlank()) return Optional.empty();
        return identitySources.stream()
                .map(source -> source.loadByTenantAndUsername(tenantId, username))
                .flatMap(Optional::stream)
                .findFirst();
    }

    private String resolveEncodedPassword(String cacheIdentity, String rawOrEncoded) {
        if (ENCODED_PREFIX.matcher(rawOrEncoded).matches()) return rawOrEncoded;
        String cacheKey = cacheIdentity + ":" + Integer.toHexString(rawOrEncoded.hashCode());
        return encodedPasswordCache.computeIfAbsent(cacheKey, k -> passwordEncoder.encode(rawOrEncoded));
    }

    @Override
    public UserIdentityDescriptor register(UserRegistrationCommand command) {
        if (!properties.oidc().selfRegistrationEnabled()) throw new SelfRegistrationDisabledException();
        validateRegistrationCommand(command);
        String tenantId = command.tenantId();
        String username = command.username().trim();
        String email = command.email().trim().toLowerCase();
        String fullName = (command.fullName() != null && !command.fullName().isBlank())
                ? command.fullName().trim() : username;
        String userId = UUID.randomUUID().toString();
        String passwordHash = passwordEncoder.encode(command.password());
        String rolesCsv = String.join(",", command.roles());
        String lockKey = tenantId + ":" + username;
        ReentrantLock lock = registrationLocks[Math.floorMod(lockKey.hashCode(), STRIPE_COUNT)];
        lock.lock();
        try {
            transactionTemplate.executeWithoutResult(status -> {
                try {
                    jdbcOperations.update(
                            INSERT_USER_SQL, userId,
                            tenantId, username, email,
                            fullName, passwordHash, rolesCsv
                    );
                } catch (DuplicateKeyException ex) {
                    throw new UserAlreadyExistsException(tenantId, username);
                }
            });
        } finally {
            lock.unlock();
        }
        eventPublisher.publishEvent(UserRegisteredEvent.builder()
                .userId(userId)
                .tenantId(tenantId)
                .username(username)
                .email(email)
                .timestamp(Instant.now())
                .build());
        return UserIdentityDescriptor.builder()
                .username(username)
                .tenantId(tenantId)
                .email(email)
                .emailVerified(false)
                .fullName(fullName)
                .roles(command.roles())
                .enabled(true)
                .build();
    }

    @Override
    public Optional<UserIdentityDescriptor> findProfile(String tenantId, String username) {
        return findByTenantAndUsername(tenantId, username);
    }

    @Override
    public PasswordResetResult requestPasswordReset(String tenantId, String usernameOrEmail) {
        if (usernameOrEmail == null || usernameOrEmail.isBlank()) {
            throw new IllegalArgumentException("Username or email is required");
        }
        String normalizedTenant = (tenantId == null || tenantId.isBlank())
                ? ConnectConstants.DEFAULT_TENANT_ID : tenantId.trim();
        log.info("[AUTH-IDENTITY] [PASSWORD-RESET-REQUESTED] tenant: [{}], account: [{}]",
                normalizedTenant, usernameOrEmail.trim());
        return PasswordResetResult.builder()
                .accepted(true)
                .message("If an account matches those details, recovery instructions have been recorded for your workspace administrator.")
                .build();
    }

    private static void validateRegistrationCommand(UserRegistrationCommand command) {
        if (command.username() == null || command.username().isBlank()) {
            throw new IllegalArgumentException("Username is required");
        }
        if (command.email() == null || command.email().isBlank() || !command.email().contains("@")) {
            throw new IllegalArgumentException("A valid email address is required");
        }
        if (command.password() == null || command.password().length() < 6) {
            throw new IllegalArgumentException("Password must be at least 6 characters");
        }
    }

    @Override
    public Optional<UserIdentityDescriptor> findByUsername(String username) {
        return findLoadedUser(null, username).map(IdentitySourceStrategy.LoadedUser::descriptor);
    }


    @Override
    public Optional<UserIdentityDescriptor> findByTenantAndUsername(String tenantId, String username) {
        return findLoadedUser(tenantId, username).map(IdentitySourceStrategy.LoadedUser::descriptor);
    }


    @Override
    public OidcUserInfo resolveUserInfo(OidcUserInfoAuthenticationContext context) {
        String username = context.getAuthorization().getPrincipalName();
        Set<String> scopes = context.getAccessToken().getScopes();
        Object claimTenant = context.getAuthorization().getAccessToken() != null
                && context.getAuthorization().getAccessToken().getClaims() != null
                ? context.getAuthorization().getAccessToken().getClaims().get(ConnectConstants.CLAIM_TENANT_ID)
                : null;
        String tenantId = claimTenant instanceof String t && !t.isBlank() ? t : null;

        OidcUserInfo.Builder builder = OidcUserInfo.builder().subject(username);
        Optional<UserIdentityDescriptor> maybeUser = findByTenantAndUsername(tenantId, username)
                .or(() -> findByUsername(username));

        if (maybeUser.isPresent()) {
            UserIdentityDescriptor user = maybeUser.get();
            if (scopes.contains(OidcScopes.PROFILE)) {
                builder.preferredUsername(user.username());
                if (user.fullName() != null && !user.fullName().isBlank()) {
                    builder.name(user.fullName());
                }
            }
            if (scopes.contains(OidcScopes.EMAIL) && user.email() != null && !user.email().isBlank()) {
                builder.email(user.email());
                builder.emailVerified(user.emailVerified());
            }
            if (properties.oidc().includeTenantClaim() && user.tenantId() != null && !user.tenantId().isBlank()) {
                builder.claim(ConnectConstants.CLAIM_TENANT_ID, user.tenantId());
            }
            if (properties.oidc().includeRolesClaim() && !user.roles().isEmpty()) {
                builder.claim(ConnectConstants.CLAIM_ROLES, user.roles());
            }
        } else if (scopes.contains(OidcScopes.PROFILE)) {
            builder.preferredUsername(username);
        }

        return builder.build();
    }


}
