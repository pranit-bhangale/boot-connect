package com.boot.connect;

import com.boot.connect.client.api.ClientCatalogPort;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class BootConnectApplicationTests {

    private static final String BOOTSTRAP_TOKEN = "test-bootstrap-token";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcOperations jdbcOperations;

    @Autowired
    private JwtDecoder jwtDecoder;

    @Autowired
    private ClientCatalogPort clientCatalog;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    @Order(1)
    void databaseStartsWithZeroPreRegisteredClientsAndUsers() {
        Integer clientCount = jdbcOperations.queryForObject("SELECT COUNT(*) FROM oauth2_registered_client", Integer.class);
        Integer userCount = jdbcOperations.queryForObject("SELECT COUNT(*) FROM boot_oauth2_user", Integer.class);
        assertThat(clientCount).isZero();
        assertThat(userCount).isZero();
    }

    @Test
    void servesBundledShadcnUiAndAuthConfig() throws Exception {
        mockMvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andExpect(result -> assertThat(result.getResponse().getContentAsString())
                        .contains("/assets/app.js")
                        .contains("/assets/app.css"));

        mockMvc.perform(get("/assets/app.js")).andExpect(status().isOk());
        mockMvc.perform(get("/assets/app.css")).andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/auth/config"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.title").value("Boot Connect"))
                .andExpect(jsonPath("$.selfRegistrationEnabled").value(true))
                .andExpect(jsonPath("$.requireTenantCode").value(true));

        mockMvc.perform(get("/csrf"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.parameterName").value("_csrf"))
                .andExpect(jsonPath("$.token").isNotEmpty());
    }

    @Test
    void endToEndUserRegistrationLoginSessionAndLogoutAcrossTenants() throws Exception {
        // Unauthenticated /api/v1/auth/me returns 401
        mockMvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isUnauthorized());

        // 1. Register user in database under companyCode "acme"
        mockMvc.perform(post("/api/v1/auth/register")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "companyCode": "acme",
                                  "username": "jdoe",
                                  "email": "jdoe@acme.io",
                                  "fullName": "Jane Doe",
                                  "password": "super-secret-password"
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.tenantId").value("acme"))
                .andExpect(jsonPath("$.username").value("jdoe"));

        // Duplicate user in same tenant returns 409 Conflict
        mockMvc.perform(post("/api/v1/auth/register")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "companyCode": "acme",
                                  "username": "jdoe",
                                  "email": "jdoe@acme.io",
                                  "fullName": "Jane Doe",
                                  "password": "super-secret-password"
                                }
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("user_already_exists"));

        // 2. Login with wrong companyCode fails
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("companyCode", "other-corp")
                        .param("username", "jdoe")
                        .param("password", "super-secret-password"))
                .andExpect(status().is3xxRedirection())
                .andExpect(result -> assertThat(result.getResponse().getRedirectedUrl()).contains("error"));

        // 3. Login with valid companyCode + username + password succeeds and sets session
        MvcResult loginResult = mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("companyCode", "acme")
                        .param("username", "jdoe")
                        .param("password", "super-secret-password"))
                .andExpect(status().is3xxRedirection())
                .andExpect(result -> assertThat(result.getResponse().getRedirectedUrl()).isEqualTo("/workspace"))
                .andReturn();

        MockHttpSession session = (MockHttpSession) loginResult.getRequest().getSession(false);
        assertThat(session).isNotNull();

        // 4. Inspect current session profile
        mockMvc.perform(get("/api/v1/auth/me").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("jdoe"))
                .andExpect(jsonPath("$.tenantId").value("acme"))
                .andExpect(jsonPath("$.email").value("jdoe@acme.io"));

        // 5. Forgot password endpoint returns 202 Accepted
        mockMvc.perform(post("/api/v1/auth/forgot-password")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "companyCode": "acme",
                                  "account": "jdoe"
                                }
                                """))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.accepted").value(true));

        // 6. Logout invalidates session
        mockMvc.perform(post("/api/v1/auth/logout")
                        .with(csrf())
                        .session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.loggedOut").value(true));

        mockMvc.perform(get("/api/v1/auth/me").session(session))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void unregisteredServerCannotObtainTokenUntilRegisteredAndRevokedIsBlocked() throws Exception {
        mockMvc.perform(post("/oauth2/token")
                        .with(httpBasic("unregistered-srv", "wrong-secret"))
                        .param("grant_type", "client_credentials")
                        .param("scope", "mcp.read"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/v1/clients/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "clientId": "m2m-srv-1",
                                  "profile": "m2m-server",
                                  "tenantId": "tenant-1",
                                  "audiences": ["boot-mcp"],
                                  "scopes": ["mcp.read"],
                                  "roles": ["ROLE_MCP_READER"]
                                }
                                """))
                .andExpect(status().isUnauthorized());

        MvcResult regResult = mockMvc.perform(post("/api/v1/clients/register")
                        .header("Authorization", "Bearer " + BOOTSTRAP_TOKEN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "clientId": "m2m-srv-1",
                                  "clientName": "MCP Consumer Server",
                                  "profile": "m2m-server",
                                  "tenantId": "tenant-1",
                                  "audiences": ["boot-mcp"],
                                  "scopes": ["mcp.read"],
                                  "roles": ["ROLE_MCP_READER"]
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.clientId").value("m2m-srv-1"))
                .andExpect(jsonPath("$.clientSecret").isNotEmpty())
                .andReturn();

        JsonNode regJson = objectMapper.readTree(regResult.getResponse().getContentAsString());
        String rawSecret = regJson.get("clientSecret").asString();

        assertThat(clientCatalog.findByClientId("m2m-srv-1")).isPresent();

        MvcResult tokenResult = mockMvc.perform(post("/oauth2/token")
                        .with(httpBasic("m2m-srv-1", rawSecret))
                        .param("grant_type", "client_credentials")
                        .param("scope", "mcp.read"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andReturn();

        String accessToken = objectMapper.readTree(tokenResult.getResponse().getContentAsString())
                .get("access_token").asString();
        Jwt jwt = jwtDecoder.decode(accessToken);
        assertThat(jwt.getAudience()).containsExactly("boot-mcp");
        assertThat(jwt.getClaimAsString("tenant_id")).isEqualTo("tenant-1");
        assertThat(jwt.getClaimAsStringList("roles")).containsExactly("ROLE_MCP_READER");

        mockMvc.perform(delete("/api/v1/clients/m2m-srv-1")
                        .header("Authorization", "Bearer " + BOOTSTRAP_TOKEN))
                .andExpect(status().isNoContent());

        mockMvc.perform(post("/oauth2/token")
                        .with(httpBasic("m2m-srv-1", rawSecret))
                        .param("grant_type", "client_credentials")
                        .param("scope", "mcp.read"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void rfc7591RegistrationAndCompleteOidcAuthorizationCodePkceFlow() throws Exception {
        MvcResult rfcReg = mockMvc.perform(post("/oauth2/register")
                        .header("Authorization", "Bearer " + BOOTSTRAP_TOKEN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "client_name": "OIDC Web Portal",
                                  "profile": "oidc-web",
                                  "tenant_id": "tenant-acme",
                                  "audiences": ["boot-api"],
                                  "grant_types": ["authorization_code", "refresh_token"],
                                  "redirect_uris": ["http://localhost:8080/login/oauth2/code/boot-connect"],
                                  "scope": "openid profile email api.read",
                                  "token_endpoint_auth_method": "client_secret_basic"
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.client_id").isNotEmpty())
                .andExpect(jsonPath("$.client_secret").isNotEmpty())
                .andReturn();

        JsonNode regNode = objectMapper.readTree(rfcReg.getResponse().getContentAsString());
        String clientId = regNode.get("client_id").asString();
        String clientSecret = regNode.get("client_secret").asString();

        mockMvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("http://localhost:9000"))
                .andExpect(jsonPath("$.userinfo_endpoint").isNotEmpty());

        mockMvc.perform(get("/oauth2/jwks"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kid").value("test-rsa-key"));

        String codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-verifier";
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
        String codeChallenge = Base64.getUrlEncoder().withoutPadding().encodeToString(digest);

        mockMvc.perform(get("/oauth2/authorize")
                        .accept(MediaType.TEXT_HTML)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", clientId)
                        .queryParam("redirect_uri", "http://localhost:8080/login/oauth2/code/boot-connect")
                        .queryParam("scope", "openid profile email api.read")
                        .queryParam("code_challenge", codeChallenge)
                        .queryParam("code_challenge_method", "S256"))
                .andExpect(status().is3xxRedirection());

        MvcResult loginResult = mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("companyCode", "tenant-acme")
                        .param("username", "alice")
                        .param("password", "alice-secret"))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        MockHttpSession userSession = (MockHttpSession) loginResult.getRequest().getSession(false);
        assertThat(userSession).isNotNull();

        MvcResult authorizeResult = mockMvc.perform(get("/oauth2/authorize")
                        .session(userSession)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", clientId)
                        .queryParam("redirect_uri", "http://localhost:8080/login/oauth2/code/boot-connect")
                        .queryParam("scope", "openid profile email api.read")
                        .queryParam("code_challenge", codeChallenge)
                        .queryParam("code_challenge_method", "S256")
                        .queryParam("state", "xyz-state"))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String redirectedUrl = authorizeResult.getResponse().getRedirectedUrl();
        assertThat(redirectedUrl).contains("code=");
        String code = extractQueryParam(redirectedUrl, "code");

        MvcResult tokenResult = mockMvc.perform(post("/oauth2/token")
                        .with(httpBasic(clientId, clientSecret))
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", "http://localhost:8080/login/oauth2/code/boot-connect")
                        .param("code_verifier", codeVerifier))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.id_token").isNotEmpty())
                .andExpect(jsonPath("$.refresh_token").isNotEmpty())
                .andReturn();

        JsonNode tokenJson = objectMapper.readTree(tokenResult.getResponse().getContentAsString());
        String accessToken = tokenJson.get("access_token").asString();
        String idToken = tokenJson.get("id_token").asString();
        String refreshToken = tokenJson.get("refresh_token").asString();

        Jwt decodedIdToken = jwtDecoder.decode(idToken);
        assertThat(decodedIdToken.getSubject()).isEqualTo("alice");
        assertThat(decodedIdToken.getClaimAsString("email")).isEqualTo("alice@acme.test");
        assertThat(decodedIdToken.getClaimAsString("tenant_id")).isEqualTo("tenant-acme");
        assertThat(decodedIdToken.getClaimAsStringList("roles")).contains("ROLE_ADMIN", "ROLE_USER");

        mockMvc.perform(get("/userinfo")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sub").value("alice"))
                .andExpect(jsonPath("$.email").value("alice@acme.test"))
                .andExpect(jsonPath("$.tenant_id").value("tenant-acme"));

        mockMvc.perform(post("/oauth2/token")
                        .with(httpBasic(clientId, clientSecret))
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", refreshToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty());

        mockMvc.perform(post("/oauth2/revoke")
                        .with(httpBasic(clientId, clientSecret))
                        .param("token", accessToken))
                .andExpect(status().isOk());
    }

    @Test
    void concurrentDuplicateRegistrationsSerializeSafelyWithSingleWinner() throws Exception {
        int threads = 12;
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Integer>> futures = new ArrayList<>();

        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int i = 0; i < threads; i++) {
                futures.add(executor.submit(() -> {
                    ready.countDown();
                    start.await();
                    MvcResult result = mockMvc.perform(post("/api/v1/clients/register")
                                    .header("Authorization", "Bearer " + BOOTSTRAP_TOKEN)
                                    .contentType(MediaType.APPLICATION_JSON)
                                    .content("""
                                            {
                                              "clientId": "race-client-id",
                                              "profile": "m2m-server",
                                              "tenantId": "tenant-race",
                                              "audiences": ["boot-mcp"],
                                              "scopes": ["mcp.read"]
                                            }
                                            """))
                            .andReturn();
                    return result.getResponse().getStatus();
                }));
            }
            ready.await();
            start.countDown();

            List<Integer> statuses = new ArrayList<>();
            for (Future<Integer> f : futures) {
                statuses.add(f.get());
            }
            long created = statuses.stream().filter(s -> s == 201).count();
            long conflicts = statuses.stream().filter(s -> s == 409).count();
            assertThat(created).isEqualTo(1);
            assertThat(conflicts).isEqualTo(threads - 1);
        }
    }

    @Test
    void rejectsOutOfPolicyRegistration() throws Exception {
        mockMvc.perform(post("/api/v1/clients/register")
                        .header("Authorization", "Bearer " + BOOTSTRAP_TOKEN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "clientId": "bad-client",
                                  "profile": "m2m-server",
                                  "audiences": ["unknown-service"],
                                  "scopes": ["mcp.read"]
                                }
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_client_metadata"));
    }

    @Test
    void enforcesYamlConfiguredInternalAndApiSecurityRules() throws Exception {
        mockMvc.perform(get("/actuator/modulith"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/actuator/info"))
                .andExpect(status().isOk());

        MvcResult regResult = mockMvc.perform(post("/api/v1/clients/register")
                        .header("Authorization", "Bearer " + BOOTSTRAP_TOKEN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "clientId": "ops-monitor-srv",
                                  "profile": "m2m-server",
                                  "tenantId": "tenant-ops",
                                  "audiences": ["boot-ops"],
                                  "scopes": ["ops.read"]
                                }
                                """))
                .andExpect(status().isCreated())
                .andReturn();

        String secret = objectMapper.readTree(regResult.getResponse().getContentAsString())
                .get("clientSecret").asString();

        MvcResult tokenResult = mockMvc.perform(post("/oauth2/token")
                        .with(httpBasic("ops-monitor-srv", secret))
                        .param("grant_type", "client_credentials")
                        .param("scope", "ops.read"))
                .andExpect(status().isOk())
                .andReturn();

        String opsToken = objectMapper.readTree(tokenResult.getResponse().getContentAsString())
                .get("access_token").asString();

        mockMvc.perform(get("/actuator/modulith")
                        .header("Authorization", "Bearer " + opsToken))
                .andExpect(status().isOk());
    }

    private static String extractQueryParam(String url, String name) {
        String query = url.substring(url.indexOf('?') + 1);
        for (String pair : query.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2 && name.equals(kv[0])) {
                return kv[1];
            }
        }
        throw new IllegalStateException("Missing query param " + name + " in " + url);
    }
}
