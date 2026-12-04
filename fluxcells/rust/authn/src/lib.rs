//! Built-in Multi-App AuthN Fluxcell (`fluxcell-authn`)
//!
//! Owns all `/authn/*` routes, subscriptions, declarative PostgreSQL migrations,
//! branded OTP email templates, DTOs, and HTTP workflow handlers.
//! Exports standard SpectraFlux WASM entrypoints via `export_fluxcell!(AuthnFluxcell)`.

pub mod dto;
pub mod handlers;
pub mod host;
pub mod templates;

use fluxcell_sdk::http::{HttpRequest, HttpResponse, RouteMeta};
use fluxcell_sdk::{export_fluxcell, Fluxcell, FluxcellMetadata, MigrationDef};

/// Returns the canonical HTTP route table for the `authn` fluxcell (mounted at `/authn`).
pub fn authn_routes() -> Vec<RouteMeta> {
    vec![
        RouteMeta::post("/register", "Register a new email/password account"),
        RouteMeta::get("/verify-email", "Verify email address via link token"),
        RouteMeta::post("/verify-email", "Verify email address via token or 6-digit code"),
        RouteMeta::post("/login", "Sign in with email and password"),
        RouteMeta::post("/refresh", "Rotate refresh token and mint fresh access JWT"),
        RouteMeta::post("/logout", "Revoke current session and refresh token family"),
        RouteMeta::post("/logout-all", "Revoke all active sessions for authenticated user"),
        RouteMeta::post("/password/forgot", "Request password reset OTP email"),
        RouteMeta::post("/password/reset", "Complete password reset via OTP and new password"),
        RouteMeta::post("/magic-link/request", "Request passwordless magic-link sign-in email"),
        RouteMeta::get("/magic-link/verify", "Redeem magic-link token via link"),
        RouteMeta::post("/magic-link/verify", "Redeem magic-link token or 6-digit code"),
        RouteMeta::get("/me", "Return authenticated user claims, roles, and permissions"),
        RouteMeta::get("/policy", "Return public app auth policy (password min length, enabled methods)"),
        RouteMeta::post("/passkeys/register/start", "Begin WebAuthn passkey registration (Bearer JWT)"),
        RouteMeta::post("/passkeys/register/finish", "Complete WebAuthn passkey registration (Bearer JWT)"),
        RouteMeta::post("/passkeys/login/start", "Begin WebAuthn passkey sign-in"),
        RouteMeta::post("/passkeys/login/finish", "Complete WebAuthn passkey sign-in and issue tokens"),
        RouteMeta::get("/passkeys", "List registered passkeys for authenticated user"),
        RouteMeta::delete("/passkeys/{id}", "Delete a registered passkey for authenticated user"),
        RouteMeta::get("/.well-known/jwks.json", "Global JWKS public keys"),
        RouteMeta::get("/apps/{app}/.well-known/jwks.json", "Per-app JWKS public keys"),
        RouteMeta::get("/.well-known/openid-configuration", "OIDC Discovery document"),
        RouteMeta::get("/status", "AuthN fluxcell health and routes"),
    ]
}

/// Returns the broker event topics subscribed by the `authn` fluxcell.
pub fn authn_subscriptions() -> Vec<String> {
    vec![
        "auth.magic_link".to_string(),
        "auth.password_reset".to_string(),
        "mutation.requestmagiclink".to_string(),
    ]
}

/// Returns the declarative `dbmate`-formatted PostgreSQL migrations owned by `authn`.
/// Executed by the SpectraFlux chassis ONLY when `[fluxcells.authn]` is enabled/activated.
pub fn authn_migrations() -> Vec<MigrationDef> {
    vec![
        MigrationDef::new(
            "20261201000001",
            "rename_auth_user_roles_tenant_to_app",
            include_str!("../db/migrations/20261201000001_rename_auth_user_roles_tenant_to_app.sql"),
        ),
        MigrationDef::new(
            "20261201000002",
            "create_auth_users",
            include_str!("../db/migrations/20261201000002_create_auth_users.sql"),
        ),
        MigrationDef::new(
            "20261201000003",
            "create_auth_signing_keys",
            include_str!("../db/migrations/20261201000003_create_auth_signing_keys.sql"),
        ),
        MigrationDef::new(
            "20261202000001",
            "create_auth_passkeys",
            include_str!("../db/migrations/20261202000001_create_auth_passkeys.sql"),
        ),
    ]
}

/// Returns the JSON Schema describing `[fluxcells.authn.config]` / `[fluxcells.authn.apps.<id>]`.
pub fn authn_config_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "signup_mode": { "type": "string", "enum": ["open", "invite_only", "disabled"] },
            "require_email_verification": { "type": "boolean" },
            "allow_password_login": { "type": "boolean" },
            "allow_magic_link_login": { "type": "boolean" },
            "access_ttl_secs": { "type": "integer", "minimum": 60 },
            "refresh_ttl_secs": { "type": "integer", "minimum": 60 },
            "otp_ttl_secs": { "type": "integer", "minimum": 60 },
            "password_min_length": { "type": "integer", "minimum": 8 },
            "delivery_mode": { "type": "string", "enum": ["json", "cookie", "dual"] }
        }
    })
}

/// Builds the OIDC Discovery document for `/authn/.well-known/openid-configuration`.
pub fn get_openid_configuration(base_url: &str, issuer_override: Option<&str>) -> serde_json::Value {
    let base = base_url.trim_end_matches('/');
    serde_json::json!({
        "issuer": issuer_override.map(|s| s.to_string()).unwrap_or_else(|| format!("{}/authn", base)),
        "jwks_uri": format!("{}/authn/.well-known/jwks.json", base),
        "token_endpoint": format!("{}/authn/login", base),
        "userinfo_endpoint": format!("{}/authn/me", base),
        "id_token_signing_alg_values_supported": ["RS256", "EdDSA", "HS256"],
        "subject_types_supported": ["public"],
    })
}

/// Guest WASM entrypoint struct for hot-swappable `authn.wasm` deployments.
pub struct AuthnFluxcell;

impl Fluxcell for AuthnFluxcell {
    fn metadata() -> FluxcellMetadata {
        FluxcellMetadata::new(
            env!("CARGO_PKG_VERSION"),
            "Multi-app email/password + magic-link authentication fluxcell",
        )
    }

    fn routes() -> Vec<RouteMeta> {
        authn_routes()
    }

    fn subscriptions() -> Vec<String> {
        authn_subscriptions()
    }

    fn migrations() -> Vec<MigrationDef> {
        authn_migrations()
    }

    fn config_schema() -> Option<serde_json::Value> {
        Some(authn_config_schema())
    }

    fn handle_http(req: HttpRequest) -> HttpResponse {
        let clean = req.path.split('?').next().unwrap_or(&req.path);
        let clean = clean.strip_prefix("/authn").unwrap_or(clean);
        match (req.method.as_str(), clean) {
            ("GET", "/status") => HttpResponse::json(&serde_json::json!({
                "status": "ok",
                "fluxcell": "authn",
                "mount_path": "/authn",
                "routes": authn_routes(),
                "subscriptions": authn_subscriptions(),
            })),
            ("GET", "/.well-known/jwks.json") => match fluxcell_sdk::Crypto::jwks_json("") {
                Ok(jwks) => HttpResponse::json(&jwks),
                Err(e) => HttpResponse::json_with_status(500, &serde_json::json!({ "error": e })),
            },
            ("GET", p) if p.starts_with("/apps/") && p.ends_with("/.well-known/jwks.json") => {
                let app_seg = p
                    .trim_start_matches("/apps/")
                    .trim_end_matches("/.well-known/jwks.json")
                    .trim_matches('/');
                match fluxcell_sdk::Crypto::jwks_json(app_seg) {
                    Ok(jwks) => HttpResponse::json(&jwks),
                    Err(e) => HttpResponse::json_with_status(500, &serde_json::json!({ "error": e })),
                }
            }
            ("GET", "/.well-known/openid-configuration") => {
                let base = fluxcell_sdk::Config::get_or("base_url", "http://127.0.0.1:8081");
                HttpResponse::json(&get_openid_configuration(&base, None))
            }
            _ => HttpResponse::not_found(format!("Unhandled guest route: {} {}", req.method, req.path)),
        }
    }
}

export_fluxcell!(AuthnFluxcell);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authn_migrations_embedded_and_valid() {
        let migs = authn_migrations();
        assert_eq!(migs.len(), 4);
        for m in &migs {
            assert!(!m.version.is_empty());
            assert!(!m.name.is_empty());
            assert!(m.raw_sql.contains("-- migrate:up"));
            assert!(m.raw_sql.contains("-- migrate:down"));
        }
    }
}
