package com.boot.connect.security.internal;

import com.boot.connect.client.api.ClientRegistrationPort;
import com.boot.connect.identity.api.UserIdentityPort;
import com.boot.connect.registration.api.DynamicClientRegistrationAuthenticationProvider;
import com.boot.connect.registration.api.RegistrationAccessPolicy;
import com.boot.connect.shared.api.ConnectProperties;
import com.boot.connect.shared.api.ConnectProperties.EndpointsSpec;
import com.boot.connect.shared.api.ConnectProperties.RegistrationMode;
import com.boot.connect.shared.api.ConnectProperties.SecuritySpec;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.List;
import java.util.Set;

/**
 * YAML-driven Spring Security 7 configuration for OAuth 2.1 / OIDC endpoints,
 * dynamic registration, multi-tenant UI authentication, internal actuator/admin endpoints, and API security rules.
 */
@Configuration
@EnableWebSecurity
class SecurityConfiguration {

    @Bean
    @Order(1)
    SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http,
            ConnectProperties properties,
            UserIdentityPort userIdentityPort,
            ClientRegistrationPort registrationPort,
            RegistrationAccessPolicy accessPolicy,
            List<BearerAuthenticationStrategy> bearerStrategies
    ) {
        OAuth2AuthorizationServerConfigurer configurer = new OAuth2AuthorizationServerConfigurer();
        RequestMatcher endpointsMatcher = configurer.getEndpointsMatcher();
        if (properties.oidc().enabled()) {
            configurer.oidc(oidc -> oidc.userInfoEndpoint(userInfo ->
                    userInfo.userInfoMapper(userIdentityPort::resolveUserInfo)));
        }
        if (properties.registration().enabled()) {
            DynamicClientRegistrationAuthenticationProvider dynamicRegistrationProvider =
                    new DynamicClientRegistrationAuthenticationProvider(registrationPort, accessPolicy);
            configurer.clientRegistrationEndpoint(reg ->
                    reg.authenticationProviders(providers -> {
                        providers.clear();
                        providers.add(dynamicRegistrationProvider);
                    }));
        }
        MediaTypeRequestMatcher htmlMatcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
        htmlMatcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
        AuthenticationManager bearerManager = compositeBearerAuthManager(bearerStrategies);
        return http
                .securityMatcher(endpointsMatcher)
                .with(configurer, Customizer.withDefaults())
                .csrf(csrf -> csrf.ignoringRequestMatchers(endpointsMatcher))
                .authorizeHttpRequests(auth -> {
                    if (properties.registration().enabled() && properties.registration().mode() == RegistrationMode.OPEN) {
                        auth.requestMatchers(HttpMethod.POST, properties.endpoints().clientRegistrationEndpoint()).permitAll();
                    }
                    auth.anyRequest().authenticated();
                })
                .exceptionHandling(exceptions ->
                        exceptions.defaultAuthenticationEntryPointFor(
                                new LoginUrlAuthenticationEntryPoint(properties.oidc().loginPath()), htmlMatcher))
                .oauth2ResourceServer(oauth2 ->
                        oauth2.jwt(jwt -> jwt.authenticationManager(bearerManager)))
                .build();
    }

    private static AuthenticationManager compositeBearerAuthManager(List<BearerAuthenticationStrategy> strategies) {
        return authentication -> {
            if (!(authentication instanceof BearerTokenAuthenticationToken bearer)) {
                throw new AuthenticationServiceException("Unsupported bearer authentication token");
            }
            HttpServletRequest request = currentRequest();
            return strategies.stream()
                    .filter(strategy -> strategy.supports(request, bearer))
                    .findFirst()
                    .orElseThrow(() -> new AuthenticationServiceException("No matching bearer authentication strategy"))
                    .authenticate(bearer);
        };
    }

    private static HttpServletRequest currentRequest() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            return attrs.getRequest();
        }
        return null;
    }

    @Bean
    @Order(2)
    SecurityFilterChain defaultSecurityFilterChain(
            HttpSecurity http,
            ConnectProperties properties,
            EndpointAuthorizationRuleApplier ruleApplier,
            List<BearerAuthenticationStrategy> bearerStrategies
    ) {
        SecuritySpec security = properties.security();
        AuthenticationManager bearerManager = compositeBearerAuthManager(bearerStrategies);
        http.addFilterBefore(new TenantLoginFilter(), UsernamePasswordAuthenticationFilter.class);
        http.csrf(csrf -> csrf.ignoringRequestMatchers(security.csrfIgnorePaths().toArray(String[]::new)));
        http.authorizeHttpRequests(auth -> {
            auth.requestMatchers(security.permitAllPaths().toArray(String[]::new)).permitAll();
            auth.requestMatchers(SecurityConstants.SPA_PUBLIC_ROUTES).permitAll();
            auth.requestMatchers(SecurityConstants.AUTH_PUBLIC_APIS).permitAll();
            auth.requestMatchers("/api/v1/auth/me").permitAll();
            if (properties.registration().enabled() && properties.registration().mode() == RegistrationMode.OPEN) {
                auth.requestMatchers(security.registrationApiBasePath() + "/**").permitAll();
            }
            ruleApplier.applyRules(auth, security.endpointRules());
            auth.anyRequest().authenticated();
        });
        http.exceptionHandling(exceptions ->
                exceptions.defaultAuthenticationEntryPointFor(
                        new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED), PathPatternRequestMatcher.withDefaults().matcher("/api/**")
                ));
        http.oauth2ResourceServer(oauth2 ->
                oauth2.jwt(jwt -> jwt.authenticationManager(bearerManager)));
        if (security.formLoginEnabled()) {
            http.formLogin(form -> form
                    .loginPage(properties.oidc().loginPath())
                    .loginProcessingUrl(SecurityConstants.LOGIN_PROCESSING_URL)
                    .defaultSuccessUrl(properties.ui().defaultRedirectAfterLogin(), false)
                    .permitAll());
        }
        if (security.httpBasicEnabled()) http.httpBasic(Customizer.withDefaults());
        return http.build();
    }

    @Bean
    AuthorizationServerSettings authorizationServerSettings(ConnectProperties properties) {
        EndpointsSpec spec = properties.endpoints();
        return AuthorizationServerSettings.builder()
                .issuer(properties.issuerUri())
                .authorizationEndpoint(spec.authorizationEndpoint())
                .tokenEndpoint(spec.tokenEndpoint())
                .jwkSetEndpoint(spec.jwkSetEndpoint())
                .tokenIntrospectionEndpoint(spec.tokenIntrospectionEndpoint())
                .tokenRevocationEndpoint(spec.tokenRevocationEndpoint())
                .clientRegistrationEndpoint(spec.clientRegistrationEndpoint())
                .oidcUserInfoEndpoint(spec.oidcUserInfoEndpoint())
                .oidcLogoutEndpoint(spec.oidcLogoutEndpoint())
                .build();
    }
}
