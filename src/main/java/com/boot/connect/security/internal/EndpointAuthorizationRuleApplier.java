package com.boot.connect.security.internal;

import com.boot.connect.shared.api.ConnectConstants;
import com.boot.connect.shared.api.ConnectProperties.AccessPolicy;
import com.boot.connect.shared.api.ConnectProperties.EndpointRuleSpec;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;
import org.springframework.stereotype.Component;

import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiConsumer;

/**
 * Applies declarative YAML {@link EndpointRuleSpec} entries uniformly using a strategy dispatch table.
 */
@Component
class EndpointAuthorizationRuleApplier {

    private static final Map<AccessPolicy, BiConsumer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizedUrl, EndpointRuleSpec>> POLICY_HANDLERS;

    static {
        EnumMap<AccessPolicy, BiConsumer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizedUrl, EndpointRuleSpec>> map = new EnumMap<>(AccessPolicy.class);
        map.put(AccessPolicy.PERMIT_ALL, (url, _) -> url.permitAll());
        map.put(AccessPolicy.AUTHENTICATED, (url, _) -> url.authenticated());
        map.put(AccessPolicy.DENY_ALL, (url, _) -> url.denyAll());
        map.put(AccessPolicy.HAS_ANY_AUTHORITY, (url, rule) -> url.hasAnyAuthority(requireAuthorities(rule)));
        map.put(AccessPolicy.HAS_SCOPE, (url, rule) -> {
            String[] scopes = requireAuthorities(rule);
            String[] prefixed = new String[scopes.length];
            for (int i = 0; i < scopes.length; i++) {
                prefixed[i] = scopes[i].startsWith(ConnectConstants.SCOPE_PREFIX) ? scopes[i] : ConnectConstants.SCOPE_PREFIX + scopes[i];
            }
            url.hasAnyAuthority(prefixed);
        });
        map.put(AccessPolicy.HAS_ROLE, (url, rule) -> {
            String[] roles = requireAuthorities(rule);
            String[] normalized = new String[roles.length];
            for (int i = 0; i < roles.length; i++) {
                normalized[i] = roles[i].startsWith(ConnectConstants.ROLE_PREFIX) ? roles[i].substring(ConnectConstants.ROLE_PREFIX.length()) : roles[i];
            }
            url.hasAnyRole(normalized);
        });
        POLICY_HANDLERS = Map.copyOf(map);
    }

    private static String[] requireAuthorities(EndpointRuleSpec rule) {
        if (rule.authorities().isEmpty()) {
            throw new IllegalStateException("YAML endpoint rule for %s with access %s requires non-empty 'authorities'".formatted(rule.patterns(), rule.access()));
        }
        return rule.authorities().toArray(String[]::new);
    }

    void applyRules(AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry auth, List<EndpointRuleSpec> rules) {
        for (EndpointRuleSpec rule : rules) {
            BiConsumer<AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizedUrl, EndpointRuleSpec> handler = POLICY_HANDLERS.get(rule.access());
            String[] patterns = rule.patterns().toArray(String[]::new);
            if (rule.methods().isEmpty()) {
                handler.accept(auth.requestMatchers(patterns), rule);
                continue;
            }
            for (String method : rule.methods()) {
                HttpMethod httpMethod = HttpMethod.valueOf(method.trim().toUpperCase(Locale.ROOT));
                handler.accept(auth.requestMatchers(httpMethod, patterns), rule);
            }
        }
    }
}
