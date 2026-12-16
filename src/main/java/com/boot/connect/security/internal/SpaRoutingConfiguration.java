package com.boot.connect.security.internal;

import com.boot.connect.shared.api.ConnectProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.config.annotation.ViewControllerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.Map;

/**
 * Forwards SPA routes to the bundled shadcn/ui React application ({@code /index.html})
 * and exposes CSRF token metadata at {@code /csrf}.
 */
@Configuration
class SpaRoutingConfiguration implements WebMvcConfigurer {

    private final ConnectProperties properties;

    SpaRoutingConfiguration(ConnectProperties properties) {
        this.properties = properties;
    }

    @Override
    public void addViewControllers(ViewControllerRegistry registry) {
        registry.addViewController("/").setViewName(SecurityConstants.INDEX_FORWARD);
        registry.addViewController(properties.oidc().loginPath()).setViewName(SecurityConstants.INDEX_FORWARD);
        registry.addViewController("/register").setViewName(SecurityConstants.INDEX_FORWARD);
        registry.addViewController("/forgot-password").setViewName(SecurityConstants.INDEX_FORWARD);
        registry.addViewController("/workspace").setViewName(SecurityConstants.INDEX_FORWARD);
        registry.addViewController("/clients").setViewName(SecurityConstants.INDEX_FORWARD);
    }

    @RestController
    static class CsrfTokenEndpoint {

        @GetMapping(SecurityConstants.CSRF_ENDPOINT)
        Map<String, String> csrf(CsrfToken token) {
            return Map.of(
                    "parameterName", token.getParameterName(),
                    "headerName", token.getHeaderName(),
                    "token", token.getToken()
            );
        }
    }
}
