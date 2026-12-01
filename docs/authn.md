# Authentication (AuthN) in SpectraFlux

SpectraFlux acts as the **downstream WebAssembly execution chassis** paired with SpectraGQL. In the combined Spectra architecture, authentication responsibilities are cleanly separated:

* **SpectraGQL (Edge):** Performs stateless **token verification** (OIDC/JWKS `RS256`/`Ed25519`, symmetric `HS256`, scoped M2M service tokens, or custom WASM interceptors), strips spoofable identity headers, sets trusted `X-Spectra-App` headers from matched `[[apps]]`, and injects verified identity claims downstream.
* **SpectraFlux (Chassis):** Hosts **token issuance** (via the dedicated **`authn` Fluxcell** at `/authn` or the lightweight `magic-link` Fluxcell at `/auth`), **control-plane AuthN** (Admin & Deployer APIs), **outbound service AuthN** (`auth_token_env`), and **webhook HMAC-SHA256 signing/verification**.

---

## 0. Built-In Multi-App `authn` Fluxcell (`fluxcells/rust/authn`, mounted at `/authn`)

SpectraFlux ships with a dedicated, hot-swappable **`authn` Fluxcell** (`fluxcells/rust/authn`, `crate-type = ["cdylib", "rlib"]`) mounted at `/authn`. It owns its own PostgreSQL migrations (`fluxcells/rust/authn/db/migrations/*.sql` — applied **only when `[fluxcells.authn]` is enabled** and granted the `migrations` capability), HTTP handlers, DTOs, and branded OTP email templates.

### Supported Authentication Methods
1. **Email + Password**: OWASP Argon2id hashing (`m=19456 KiB, t=2, p=1`) on `spawn_blocking` with a bounded concurrency semaphore, constant-time dummy verification (anti-enumeration), configurable per-app `password_min_length`, progressive lockout (`max_failed_logins` / `lockout_duration_secs`), and email verification (`require_email_verification`).
2. **Passwordless Magic-Link & 6-Digit OTP**: Purpose-scoped (`verify_email`, `password_reset`, `magic_login`) single-use tokens (`GETDEL`) and email-bound 6-digit codes (5-attempt cap) in `internal-storage`.
3. **WebAuthn / Passkeys (iPhone Face ID, MacBook Touch ID, iCloud Keychain)**: Full WebAuthn Level 2/3 registration & assertion verification (`ES256` P-256, `EdDSA`, `RS256`) backed by `auth_passkeys` (fluxcell-owned migration) with Apple iCloud Keychain synced passkey support (`backup_eligible = true`, `sign_count == 0`).
4. **Rotating Refresh Tokens & Reuse Detection**: Short-lived access JWTs (`sub` = immutable UUIDv7, `email`, `email_verified`, `app_id`, `roles`, `permissions`, `jti`, `sid`) paired with rotating stateful refresh tokens in `internal-storage`. Replaying a rotated refresh token immediately revokes the entire session family. Supports dual-mode delivery (JSON body and/or `HttpOnly; Secure; SameSite` cookie via `delivery_mode` or `X-Auth-Mode: cookie`).

### Mounted Routes (`/authn/*`)
| Method & Path | Purpose |
| :--- | :--- |
| `GET /authn/policy` | Public per-app policy discovery (`signup_mode`, `password_min_length`, enabled methods, passkey `rp_id`) |
| `POST /authn/register` | Email/password signup (anti-enumeration `202 Accepted`, sends `verify_email` OTP) |
| `GET / POST /authn/verify-email` | Verify email via link token or `(email, code)` |
| `POST /authn/login` | Constant-time Argon2id login -> JWT + rotating refresh token |
| `POST /authn/refresh` | Rotate refresh token & re-query `auth_user_roles` (with `role_permissions` expansion) |
| `POST /authn/logout` / `POST /authn/logout-all` | Revoke current session or all user sessions |
| `POST /authn/password/forgot` / `POST /authn/password/reset` | Request reset OTP & reset password (revokes all existing sessions) |
| `POST /authn/magic-link/request` / `GET,POST /authn/magic-link/verify` | Passwordless magic-link sign-in |
| `POST /authn/passkeys/register/{start,finish}` | Register iPhone/MacBook/FIDO2 passkey (Bearer JWT) |
| `POST /authn/passkeys/login/{start,finish}` | Passwordless / Conditional UI passkey sign-in -> JWT + refresh token |
| `GET /authn/passkeys` / `DELETE /authn/passkeys/:id` | List or revoke registered passkeys (Bearer JWT) |
| `GET /authn/me` | Return authenticated user claims, roles, and permissions |
| `GET /authn/.well-known/jwks.json` | Global JWKS (`RS256` / `EdDSA` auto-persisted in `auth_signing_keys`) |
| `GET /authn/apps/:app/.well-known/jwks.json` | Per-app JWKS public keys |
| `GET /authn/.well-known/openid-configuration` | OIDC discovery document |
| `GET /authn/status` | Health, mounted routes, and subscriptions |

### Admin Role Management (`/_flux/admin/authn/*`)
- `GET /_flux/admin/authn/apps/:app/users/:user_id/roles` — Inspect assigned roles and permissions.
- `PUT /_flux/admin/authn/apps/:app/users/:user_id/roles` — Assign/update roles & permissions in `auth_user_roles` (validated against `allowed_roles` when configured).

### Per-App Auth Policy (`[auth]` & `[auth.apps.<app_id>]`)
SpectraFlux standardizes on **`app` (`app_id`)** matching SpectraGQL's `[[apps]]` (`#[serde(alias = "tenants")]` kept for backwards compatibility):

```toml
[auth]
signup_mode = "open"                  # "open" | "invite_only" | "disabled"
require_email_verification = true
allow_password_login = true
allow_magic_link_login = true
password_min_length = 12
password_max_length = 128
access_ttl_secs = 900
refresh_ttl_secs = 2592000
delivery_mode = "dual"                # "json" | "cookie" | "dual"

[auth.signing]
alg = "RS256"                         # "RS256" (default) | "EdDSA" | "HS256"

[auth.apps.example_app]
signup_mode = "invite_only"
password_min_length = 10
allowed_domains = ["example.com"]
default_roles = ["member"]
allowed_roles = ["member", "editor", "admin"]
role_permissions = { member = ["docs:read"], editor = ["docs:read", "docs:write"], admin = ["*"] }

[auth.apps.example_app.passkeys]
enabled = true
rp_id = "example.com"
rp_name = "Example App"
allowed_origins = ["https://example.com"]
user_verification = "preferred"
```

* **JWT Signing Keys & Per-App HS256 Secret Isolation:**
  * **RS256 / EdDSA (Recommended Default):** Auto-generated and persisted per `app_id` in `auth_signing_keys`, exposed via `/authn/apps/:app/.well-known/jwks.json` for SpectraGQL's `RbacRequestInterceptor`.
  * **HS256 Secret Precedence:** `signing.hs256_secret_env` → `SPECTRA_JWT_SECRET_<APP_ID_UPPER>` (e.g. `SPECTRA_JWT_SECRET_EXAMPLE_APP`) → global `SPECTRA_JWT_SECRET`. Fails fast in production if no secret is configured.

---

## 1. Built-In `magic-link` Fluxcell (Lightweight Passwordless AuthN)

SpectraFlux ships with a built-in, zero-external-IdP **`magic-link` Fluxcell** mounted by default at `/auth`. It provides passwordless magic links and 6-digit numeric OTPs backed by `internal-storage` and issues `HS256` JWTs compatible with SpectraGQL's `RbacRequestInterceptor`.

### End-to-End Authentication Flow

```mermaid
sequenceDiagram
    participant Client
    participant Gateway as SpectraGQL Edge
    participant Broker as Event Broker
    participant Flux as SpectraFlux (magic_link)
    participant Store as internal-storage (Kevy)
    participant Mailer as Transactional Mailer

    Client->>Gateway: mutation requestMagicLink(email, tenant)
    Gateway->>Broker: Publish mutation.requestmagiclink
    Broker->>Flux: Deliver event
    Flux->>Flux: Resolve [auth.tenants.<tenant>] & validate email/allowed_domains
    Flux->>Store: SET magic_token:<256-bit-hex> & magic_token:<6-digit-otp> (TTL = magic_link_ttl_secs)
    Flux->>Mailer: Send branded HTML + text email (verify_url + 6-digit code)
    Client->>Flux: GET/POST /auth/verify?token=... (or code=...)
    Flux->>Store: Atomic GETDEL magic_token:<token|code>
    Flux->>Flux: Mint HS256 JWT (exp = session_ttl_secs, sub = email, org_id = tenant)
    Flux->>Store: Preload auth:session:<id>:roles & auth:user:<email>:roles (TTL = session_ttl_secs)
    Flux-->>Client: 200 { status: "VERIFIED", email, tenant, session_id, roles, expires_in, token }
```

### Cryptographic & Storage Details
* **Magic Token:** 256-bit SHA-256 hex string (`mint_magic_token`).
* **6-Digit OTP:** Cryptographically random 6-digit numeric code (`100000..=999999`, `mint_magic_code`).
* **Single-Use Redemption:** `/auth/verify` strips hyphens/spaces and redeems tokens atomically via `GETDEL` on `internal-storage` (`magic_token:<token|code>`), guaranteeing single-use semantics.
* **JWT Signing (`HS256`):** Mints an `HS256` JWT with claims `sub` (email), `email`, `roles` (`["viewer"]`), `org_id` (optional tenant), `iat`, and `exp` (`now + session_ttl_secs`).
* **Session Role Cache:** Preloads `auth:session:<session_id>:roles` and `auth:user:<email>:roles` in `internal-storage` with `session_ttl_secs` TTL.

> [!CAUTION]
> **Always set `SPECTRA_JWT_SECRET` in production.** If `SPECTRA_JWT_SECRET` is unset, the built-in `magic-link` verifier falls back to a development default (`spectra_secret_key_default`). Configure the exact same `SPECTRA_JWT_SECRET` on both SpectraFlux and SpectraGQL (`secret = "env:SPECTRA_JWT_SECRET"`).

### Mounted Routes & Subscriptions
* **Broker Subscriptions:** `auth.magic_link`, `mutation.requestmagiclink`
* **HTTP Routes (default mount `/auth`):**
  * `GET /auth/verify?token=...` or `POST /auth/verify` (`{"token":"..."}` or `{"code":"..."}`) — Redeem token/OTP and mint JWT + session. Returns `200 OK` or `401 INVALID_OR_EXPIRED_TOKEN`.
  * `GET /auth/status` — Health, routes, and subscriptions metadata.
  * `GET /auth/.well-known/openid-configuration` — OIDC discovery document (uses `FLUX__BASE_URL`, defaulting to `http://127.0.0.1:8081`).
  * `GET /auth/.well-known/jwks.json` — Returns `{"keys": []}` (HS256 uses symmetric shared secret rather than public JWK keys).
  *(Note: `POST /auth/identity/link` exists in the `fluxcell-magic-link` crate library but is not yet wired into the native HTTP dispatcher, and `/auth/verify` currently assigns default `["viewer"]` roles rather than querying PostgreSQL `auth_user_roles`.)*

### Per-App / Per-Tenant Auth Policy (`[auth]` & `[auth.tenants.<name>]`)
Mirroring `[mailer]` / `[mailer.tenants.<name>]`, SpectraFlux supports global defaults and per-tenant/app overrides for OTP lifetimes, session lifetimes, and email domain allowlists:

```toml
[auth]
magic_link_ttl_secs = 900    # 15 minutes (single-use link & 6-digit OTP)
session_ttl_secs = 86400     # 24 hours (JWT exp & internal-storage session cache)
allowed_domains = []         # Empty = any syntactically valid email domain

[auth.tenants.my_app]
magic_link_ttl_secs = 600    # 10 minutes
session_ttl_secs = 604800    # 7 days
allowed_domains = ["myapp.com"]
```

* **Environment Variable Overrides:** `FLUX__AUTH__MAGIC_LINK_TTL_SECS` (or `FLUX_AUTH_MAGIC_LINK_TTL_SECS`) and `FLUX__AUTH__SESSION_TTL_SECS` (or `FLUX_AUTH_SESSION_TTL_SECS`).
* **Email Syntax Validation:** Missing or malformed email addresses (and domains not in `allowed_domains`, when configured) are rejected prior to token minting and email dispatch.
* **User-Existence / Invite-Only Gating:** Because SpectraFlux is a generic open-source chassis (`AGENTS.md` §2), the built-in `magic-link` cell does not query application-specific user tables. Applications requiring invite-only or existing-user-only sign-in should either gate `requestMagicLink` in their upstream/edge pipeline or deploy a dedicated application AuthN Fluxcell.

### Mailer Configuration for Magic-Link Delivery
Configure `[mailer]` (and optional `[mailer.tenants.<name>]`) in `spectra-flux.toml` or via environment variables:
* **Providers:** `console` (dev stdout), `resend`, `mailtrap`, `postmark`, `sendgrid`, `smtp`.
* **Env Vars:** `FLUX__MAILER__PROVIDER` (`MAILER_PROVIDER`), `FLUX__MAILER__API_KEY`, `RESEND_API_KEY`, `MAILTRAP_API_TOKEN`, `POSTMARK_API_TOKEN`, `SENDGRID_API_KEY`, and per-tenant `FLUX__MAILER__TENANTS__<TENANT>__API_KEY`.

---

## 2. Admin & Deployer Control Plane AuthN

### 2.1 Admin Control Plane (`FLUX_ADMIN_TOKEN`)
* **Token Resolution Precedence:** `FLUX_ADMIN_TOKEN` → `FLUX_DEPLOY_TOKEN`.
* **Verification:** Constant-time comparison (`constant_time_eq`) against:
  * `Authorization: Bearer <token>`
  * Headers: `x-flux-admin-token`, `x-admin-token`, `x-deploy-token`
  * Query params: `?token=<token>` or `?admin_token=<token>`
* **Protected Endpoints:** `GET /admin/api/v1/config` (with secret redaction), `POST /admin/api/v1/config`, `POST /admin/api/v1/config/reload`, and `POST /admin/api/v1/security/lockdown`.
* **Fail-Open Dev Behavior:** If neither `FLUX_ADMIN_TOKEN` nor `FLUX_DEPLOY_TOKEN` is set, SpectraFlux logs a warning and allows admin requests. **Always set `FLUX_ADMIN_TOKEN` in production.**

### 2.2 Direct Deployer Endpoints (`/_flux/deployer/*`)
Direct deployer write endpoints (`POST /_flux/deployer/upload`, `POST /_flux/deployer/activate`, `DELETE /_flux/deployer/fluxcells/*`) enforce constant-time token verification against `SPECTRA_DEPLOY_TOKEN` → `FLUX_DEPLOY_TOKEN` → `FLUX_ADMIN_TOKEN` (accepting `Authorization: Bearer <token>`, `x-spectra-deploy-key`, `x-deploy-token`, `x-flux-admin-token`, or `x-admin-token`), returning `HTTP 401 DEPLOY_UNAUTHORIZED` on mismatch. See [deployer-and-governance.md](deployer-and-governance.md) for `DeployerGuard` dual killswitches and `SSRFShield`.

---

## 3. Outbound Service & Webhook AuthN

### 3.1 Outbound Service Bearer Injection (`[services.<name>].auth_token_env`)
To keep upstream API credentials out of guest WASM memory, SpectraFlux injects outbound `Authorization: Bearer <token>` headers on the host side when guests call `host_service::call` or health probes:

```toml
[services.billing_api]
url = "https://billing.internal.example.com"
service_type = "rest"
auth_token_env = "BILLING_SERVICE_TOKEN" # Host reads std::env::var("BILLING_SERVICE_TOKEN")
```

All outbound service calls also pass through cloud metadata SSRF blocking (`is_cloud_metadata_host`).

### 3.2 Webhook HMAC-SHA256 Signing & Verification (`fluxcell-webhook`)
The built-in `fluxcell-webhook` crate provides constant-time HMAC-SHA256 payload signing and verification (`compute_hmac_sha256(secret, payload)` and `verify_signature(secret, payload, signature_hex)`, supporting optional `sha256=` prefixes).

---

## 4. Extensibility: Custom AuthN Fluxcells & External IdPs

Today, `magic-link` is the **only built-in user-facing AuthN Fluxcell** in SpectraFlux. For alternative user authentication flows:
* **External OIDC / SSO / Passkeys:** Use an external OIDC Identity Provider (Clerk, Auth0, Keycloak, Cognito, Supabase) and configure `jwks_url` on SpectraGQL's `RbacRequestInterceptor`.
* **Custom AuthN Fluxcells (Pattern):** You can build and deploy custom WASM Fluxcells using `host_db` (PostgreSQL) and `fluxcell-storage` to implement custom credential, API-key, or OAuth callback flows and mint JWTs verified by SpectraGQL.

---

## 5. Environment Variable Quick Reference

| Environment Variable | Purpose |
| :--- | :--- |
| `SPECTRA_JWT_SECRET` | HS256 signing secret for `magic-link` JWTs (must match SpectraGQL) |
| `FLUX__BASE_URL` | Base URL used in `/.well-known/openid-configuration` |
| `FLUX__AUTH__MAGIC_LINK_TTL_SECS` | Global magic-link / 6-digit OTP TTL in seconds (default `900`) |
| `FLUX__AUTH__SESSION_TTL_SECS` | Global JWT & session cache TTL in seconds (default `86400`) |
| `FLUX_ADMIN_TOKEN` | Primary Admin API token (config get/update/reload, emergency lockdown) |
| `SPECTRA_DEPLOY_TOKEN` / `FLUX_DEPLOY_TOKEN` | Deployer write endpoint token (also fallback for Admin API) |
| `FLUX__MAILER__API_KEY` / `RESEND_API_KEY` / `MAILTRAP_API_TOKEN` | Transactional mailer credentials for magic-link emails |
