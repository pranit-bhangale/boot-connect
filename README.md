# Boot Connect — Multi-Tenant OAuth 2.1 & OIDC Authorization Server

**Boot Connect** is a generic, YAML-configured OAuth 2.1 and OpenID Connect (OIDC 1.0) Authorization Server built with **Spring Boot 4.2.0**, **Java 25** (Virtual Threads), **Spring Security 7**, **Spring Modulith**, **PostgreSQL + Flyway**, and a bundled **React + Tailwind + shadcn/ui** authentication workspace.

No clients or users are pre-inserted into the database at startup—servers/clients and end-users register dynamically, are validated against YAML policy rules, and are persisted in PostgreSQL only upon valid registration.

---

## Key Features

- **Lazy Server / Client Registration:** Supports both **RFC 7591** (`POST /oauth2/register`) and typed REST (`POST /api/v1/clients/register`). Clients are persisted to `oauth2_registered_client` and `boot_oauth2_client_policy` only after passing YAML policy validation.
- **Complete OAuth 2.1 & OIDC 1.0:** Supports `client_credentials` (M2M), `authorization_code` + **PKCE (S256)**, `refresh_token` rotation, OIDC discovery, JWKS, `/userinfo`, `/oauth2/introspect`, `/oauth2/revoke`, and `/connect/logout`.
- **Multi-Tenant Isolation (`tenant_id` / `Company Code`):**
  - Users are uniquely scoped by `(tenant_id, username)` and `(tenant_id, email)` in `boot_oauth2_user`.
  - Clients carry a `tenant_id`, `audiences`, `scopes`, `roles`, and `profile_name` enforced on every token mint (`access_token`, `id_token`, and `/userinfo`).
- **100% YAML-Driven Configuration:** Resource servers, reusable client profiles (`m2m-server`, `oidc-web`, `oidc-spa`, `hybrid-service`), registration security modes (`OPEN`, `INITIAL_ACCESS_TOKEN`, `ADMIN_JWT`), internal/API authorization rules (`boot.connect.security.endpoint-rules`), protocol endpoints, and UI branding are configured via `application*.yaml`.
- **Bundled shadcn/ui Portal:** Served directly on `http://localhost:9000` when the server starts (`/login`, `/register`, `/forgot-password`, `/workspace`) with dark/light mode toggle.
- **Concurrency & Safety:** Virtual-thread-safe striped `ReentrantLock`s wrapping `TransactionTemplate` prevent duplicate registration races, paired with optimistic `version` checks, TTL-cached client catalog lookups invalidated by domain events, constant-time bootstrap token comparison, and B-tree token/state indexes in `V1__init.sql`.

---

## Architecture (Spring Modulith)

- `shared` (`OPEN`): `ConnectProperties`, `ConnectConstants`, and domain exceptions.
- `client`: `ClientCatalogPort`, `ClientRegistrationPort`, policy validation chain (`ProfileGrantValidator`, `AudienceScopeBoundaryValidator`, `RedirectUriPolicyValidator`), `RegisteredClientMapper`, `ClientLockManager`, `ConfiguredClientCatalog`, and `TransactionalClientRegistrationService`.
- `registration`: `DynamicClientRegistrationAuthenticationProvider` (RFC 7591), `ClientRegistrationController` (`/api/v1/clients`), and `RegistrationAccessPolicy`.
- `identity`: `UserIdentityPort`, `UserRegistrationPort`, `TenantLoginContext`, `JdbcIdentitySource`, `YamlIdentitySource`, `ConnectIdentityService`, and `AuthPortalController` (`/api/v1/auth`).
- `token`: `ConfigurableKeyProvider` (`ReentrantLock` + key rotation), `JwkSourceConfiguration`, `StandardClientClaimsCustomizer`, `OidcIdTokenClaimsCustomizer`, and `ConnectTokenCustomizer`.
- `security`: `SecurityConfiguration`, `EndpointAuthorizationRuleApplier`, `BearerAuthenticationStrategy` (`InitialAccessTokenAuthStrategy`, `JwtBearerAuthStrategy`), `TenantLoginFilter`, and `SpaRoutingConfiguration`.
- `audit`: Async virtual-thread `AuthAuditListener` recording Micrometer counters and structured logs.

---

## Quick Start

### 1. Prerequisites
- Java 25
- PostgreSQL 15+ (database `boot_connect`)
- Node.js 20+ (only needed if modifying `frontend/`)

### 2. Environment & Running Locally (`dev` profile)
By default `SPRING_PROFILES_ACTIVE` defaults to `dev` ([application.yaml](file:///p:/boot-connect/src/main/resources/application.yaml)). In `dev`, ephemeral RSA keys are enabled (`ALLOW_EPHEMERAL=true`), registration mode is `OPEN`, and no dummy users or clients are seeded.

```powershell
# Optional overrides
$env:DB_HOST="localhost"
$env:DB_PORT="5432"
$env:DB_NAME="boot_connect"
$env:POSTGRES_USER="postgres"
$env:POSTGRES_PASSWORD="postgres"

.\gradlew.bat bootRun --no-daemon
```

Open **`http://localhost:9000`** in your browser to access the bundled **Boot Connect** UI (Sign In, Create Account, Forgot Password, and Workspace).

> **Note on existing databases:** All tables, `CHECK` constraints, and indexes live in [V1__init.sql](file:///p:/boot-connect/src/main/resources/db/migration/V1__init.sql). If upgrading from an older local dev database, recreate the schema cleanly before starting.

---

## Multi-Tenant Usage Walkthrough

### 1. Register an End-User in a Tenant
Using the UI at `http://localhost:9000/register` (or via API with CSRF token):

```bash
# Fetch CSRF token
CSRF=$(curl -s -c cookies.txt http://localhost:9000/csrf | jq -r '.token')

# Register user under Company Code (tenant) "acme"
curl -s -b cookies.txt -X POST http://localhost:9000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -H "X-XSRF-TOKEN: $CSRF" \
  -d '{
    "companyCode": "acme",
    "fullName": "Jane Doe",
    "username": "jdoe",
    "email": "jdoe@acme.io",
    "password": "super-secret-password"
  }'
```

### 2. Declare Resource Servers in YAML (for API Audiences & Scopes)
Add downstream resource servers in `application-dev.yaml` (or your prod YAML):

```yaml
boot:
  connect:
    resource-servers:
      boot-api:
        scope-prefix: "api."
        allowed-scopes: [ "api.read", "api.write" ]
        description: "Core API"
```

### 3. Register a Backend Server (`client_credentials`) & Mint a JWT
> In production (`INITIAL_ACCESS_TOKEN` or `ADMIN_JWT`), include `-H "Authorization: Bearer <token>"`.

```bash
# Register an M2M server for tenant "acme"
curl -s -X POST http://localhost:9000/api/v1/clients/register \
  -H "Content-Type: application/json" \
  -d '{
    "clientId": "orders-service",
    "clientName": "Orders Microservice",
    "profile": "m2m-server",
    "tenantId": "acme",
    "audiences": ["boot-api"],
    "scopes": ["api.read"],
    "roles": ["ROLE_ORDERS_READER"]
  }'
```

Use the returned `clientSecret` to request a JWT:

```bash
curl -s -u "orders-service:<clientSecret>" \
  -X POST http://localhost:9000/oauth2/token \
  -d "grant_type=client_credentials&scope=api.read"
```

The issued JWT includes `aud: ["boot-api"]`, `tenant_id: "acme"`, `azp: "orders-service"`, `client_id: "orders-service"`, `roles: ["ROLE_ORDERS_READER"]`, and `scope: ["api.read"]`.

### 4. Register an OIDC Web Client (RFC 7591) & Authenticate a Tenant User
```bash
curl -s -X POST http://localhost:9000/oauth2/register \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "Acme Web Portal",
    "profile": "oidc-web",
    "tenant_id": "acme",
    "audiences": ["boot-api"],
    "grant_types": ["authorization_code", "refresh_token"],
    "redirect_uris": ["http://localhost:8080/login/oauth2/code/boot-connect"],
    "scope": "openid profile email api.read",
    "token_endpoint_auth_method": "client_secret_basic"
  }'
```

1. Direct the user's browser to `/oauth2/authorize` with `response_type=code`, `client_id`, `redirect_uri`, `scope=openid profile email api.read`, and `code_challenge` (`S256`).
2. Unauthenticated browsers redirect to `/login`; the user enters **Company Code** (`acme`), **Username** (`jdoe`), and **Password**.
3. Exchange the returned `code` + `code_verifier` at `POST /oauth2/token` for `access_token`, `id_token`, and `refresh_token`.
4. Call `GET /userinfo` with `Authorization: Bearer <access_token>` to retrieve tenant-scoped OIDC claims (`sub`, `preferred_username`, `name`, `email`, `tenant_id`, `roles`).

---

## API Reference

| Category | Method & Path | Purpose |
|---|---|---|
| **OIDC Discovery** | `GET /.well-known/openid-configuration` | OIDC provider metadata |
| **OAuth2 Metadata** | `GET /.well-known/oauth-authorization-server` | OAuth 2.0 server metadata |
| **JWKS** | `GET /oauth2/jwks` | Public RSA verification keys |
| **Authorize** | `GET \| POST /oauth2/authorize` | Authorization Code + PKCE entry |
| **Token** | `POST /oauth2/token` | `client_credentials`, `authorization_code`, `refresh_token` |
| **Introspect / Revoke** | `POST /oauth2/introspect`, `POST /oauth2/revoke` | Token introspection and revocation |
| **UserInfo / Logout** | `GET \| POST /userinfo`, `GET \| POST /connect/logout` | OIDC claims and RP-initiated logout |
| **RFC 7591 Registration** | `POST /oauth2/register` | Standard dynamic client registration |
| **Client REST API** | `POST /api/v1/clients/register`, `GET /api/v1/clients`, `GET /api/v1/clients/{id}`, `DELETE /api/v1/clients/{id}` | Typed registration, listing, inspection, and revocation |
| **Auth Portal API** | `GET /api/v1/auth/config`, `POST /api/v1/auth/register`, `GET /api/v1/auth/me`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/forgot-password` | UI config, multi-tenant user sign-up, session profile, logout, recovery |
| **CSRF / Health** | `GET /csrf`, `GET /actuator/health/**`, `GET /actuator/info`, `GET /actuator/modulith` | CSRF token metadata and observability |

---

## YAML Security & Production Configuration

In production (`SPRING_PROFILES_ACTIVE=prod`), configure:
- `ISSUER_URI=https://auth.example.com`
- `ALLOW_EPHEMERAL=false` with real `.pem` key paths (`JWK_PUBLIC_KEY_PATH`, `JWK_PRIVATE_KEY_PATH`)
- `REGISTRATION_MODE=INITIAL_ACCESS_TOKEN` (with strong `REGISTRATION_INITIAL_ACCESS_TOKEN`) or `ADMIN_JWT`
- `boot.connect.security.endpoint-rules` for declarative internal/API protection (`PERMIT_ALL`, `AUTHENTICATED`, `HAS_SCOPE`, `HAS_ROLE`, `HAS_ANY_AUTHORITY`, `DENY_ALL`).

Example YAML internal security rule:

```yaml
boot:
  connect:
    security:
      endpoint-rules:
        - patterns: [ /actuator/modulith, /actuator/metrics/** ]
          methods: [ GET ]
          access: HAS_SCOPE
          authorities: [ ops.read ]
```

---

## Testing

Run the Gradle verification suite (includes `buildFrontend`, Spring Modulith boundary verification, H2 PostgreSQL-mode Flyway migration, end-to-end OAuth 2.1/OIDC flows, multi-tenant auth, and virtual-thread concurrency tests):

```powershell
.\gradlew.bat test --no-daemon
```
