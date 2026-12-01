//! Built-in Multi-App AuthN Fluxcell HTTP Handlers (`/authn/*`)
//!
//! Provides email/password authentication alongside magic-link login, email verification,
//! password reset, rotating refresh-token sessions, JWKS / OIDC discovery, and strict
//! PostgreSQL `auth_user_roles` lookups.

use std::sync::Arc;
use uuid::Uuid;

use crate::auth_core::jwt::{AccessTokenClaims, KeyManager};
use crate::auth_core::otp::{
    issue_otp, redeem_otp_code, redeem_otp_token, send_otp_email, OtpPurpose,
};
use crate::auth_core::password::{hash_password, verify_password_constant_time};
use crate::auth_core::ratelimit::{check_rate_limit, extract_client_ip};
use crate::auth_core::repo;
use crate::auth_core::session::{
    build_clear_refresh_cookie, build_refresh_set_cookie, create_session, extract_cookie_value,
    revoke_all_user_sessions, revoke_by_refresh_token, rotate_refresh_token,
    should_set_refresh_cookie, RefreshOutcome,
};
use crate::config::{AuthConfig, ResolvedAuthPolicy, SignupMode, TokenDeliveryMode};
use crate::db::DatabaseRegistry;
use crate::dynamic_state::DynamicChassisState;
use crate::http::RouteDefinition;
use crate::mailer::MailerConfig;
use crate::storage::FluxStorage;

pub type AuthnHttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// Returns the canonical route table for the built-in `authn` fluxcell (mounted at `/authn`).
pub fn authn_routes() -> Vec<RouteDefinition> {
    vec![
        RouteDefinition::new("POST", "/register", "Register a new email/password account"),
        RouteDefinition::new("GET", "/verify-email", "Verify email address via link token"),
        RouteDefinition::new("POST", "/verify-email", "Verify email address via token or 6-digit code"),
        RouteDefinition::new("POST", "/login", "Sign in with email and password"),
        RouteDefinition::new("POST", "/refresh", "Rotate refresh token and mint fresh access JWT"),
        RouteDefinition::new("POST", "/logout", "Revoke current session and refresh token family"),
        RouteDefinition::new("POST", "/logout-all", "Revoke all active sessions for authenticated user"),
        RouteDefinition::new("POST", "/password/forgot", "Request password reset OTP email"),
        RouteDefinition::new("POST", "/password/reset", "Complete password reset via OTP and new password"),
        RouteDefinition::new("POST", "/magic-link/request", "Request passwordless magic-link sign-in email"),
        RouteDefinition::new("GET", "/magic-link/verify", "Redeem magic-link token via link"),
        RouteDefinition::new("POST", "/magic-link/verify", "Redeem magic-link token or 6-digit code"),
        RouteDefinition::new("GET", "/me", "Return authenticated user claims, roles, and permissions"),
        RouteDefinition::new("GET", "/.well-known/jwks.json", "Global JWKS public keys"),
        RouteDefinition::new("GET", "/apps/:app/.well-known/jwks.json", "Per-app JWKS public keys"),
        RouteDefinition::new("GET", "/.well-known/openid-configuration", "OIDC Discovery document"),
        RouteDefinition::new("GET", "/status", "AuthN fluxcell health and routes"),
    ]
}

fn json_resp(status: u16, body: serde_json::Value) -> AuthnHttpResponse {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    (
        status,
        vec![("content-type".to_string(), "application/json".to_string())],
        bytes,
    )
}

fn json_resp_with_headers(
    status: u16,
    mut extra_headers: Vec<(String, String)>,
    body: serde_json::Value,
) -> AuthnHttpResponse {
    extra_headers.push(("content-type".to_string(), "application/json".to_string()));
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    (status, extra_headers, bytes)
}

fn extract_query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn extract_header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_bearer_token(headers: &[(String, String)]) -> Option<String> {
    let auth = extract_header(headers, "authorization")?;
    let stripped = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))?;
    let tok = stripped.trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

/// Deterministic app resolution order:
/// 1. `X-Spectra-App` header (set by SpectraGQL)
/// 2. Explicit `app_id` / `app` field in JSON body
/// 3. Default `""` (global `[auth]` config)
fn resolve_app_id(
    auth_cfg: &AuthConfig,
    headers: &[(String, String)],
    body_json: Option<&serde_json::Value>,
) -> std::result::Result<String, AuthnHttpResponse> {
    let candidate = extract_header(headers, "x-spectra-app").or_else(|| {
        body_json.and_then(|v| {
            v.get("app_id")
                .or_else(|| v.get("app"))
                .and_then(|s| s.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
    });

    match candidate {
        Some(app_id) => {
            if !auth_cfg.is_known_app(&app_id) {
                return Err(json_resp(
                    400,
                    serde_json::json!({
                        "error": "UNKNOWN_APP",
                        "message": format!("Unknown app '{}'", app_id),
                    }),
                ));
            }
            Ok(app_id)
        }
        None => Ok(String::new()),
    }
}

fn resolve_mailer(
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<DynamicChassisState>>>,
    app_id: &str,
) -> MailerConfig {
    let app_opt = if app_id.is_empty() { None } else { Some(app_id) };
    if let Some(ds) = dynamic_state {
        ds.load().mailer_registry.get_config(app_opt).clone()
    } else {
        MailerConfig::from_env()
    }
}

fn resolve_auth_config(
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<DynamicChassisState>>>,
) -> AuthConfig {
    if let Some(ds) = dynamic_state {
        ds.load().config.auth.clone()
    } else {
        AuthConfig::default()
    }
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
async fn issue_session_response(
    storage: &dyn FluxStorage,
    key_manager: &KeyManager,
    #[cfg(feature = "postgres")] pg_pool: Option<&Arc<deadpool_postgres::Pool>>,
    policy: &ResolvedAuthPolicy,
    headers: &[(String, String)],
    user_id: &str,
    email: &str,
    email_verified: bool,
    org_id: Option<String>,
    roles: Vec<String>,
    permissions: Vec<String>,
    mount_path: &str,
) -> AuthnHttpResponse {
    let ip = Some(extract_client_ip(headers));
    let ua = extract_header(headers, "user-agent");

    let created = match create_session(
        storage,
        &policy.app_id,
        user_id,
        policy.refresh_ttl_secs,
        ip,
        ua,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            log::error!("[AuthN] Failed to create session: {}", e);
            return json_resp(
                500,
                serde_json::json!({ "error": "SESSION_ERROR", "message": "Failed to create session" }),
            );
        }
    };

    let now = now_unix_secs();
    let claims = AccessTokenClaims {
        iss: policy.signing.issuer.clone(),
        sub: user_id.to_string(),
        aud: policy.signing.audience.clone(),
        iat: now,
        nbf: now,
        exp: now.saturating_add(policy.access_ttl_secs),
        jti: Uuid::now_v7().to_string(),
        sid: created.session_id.clone(),
        email: email.to_string(),
        email_verified,
        app_id: if policy.app_id.is_empty() {
            None
        } else {
            Some(policy.app_id.clone())
        },
        org_id,
        roles: roles.clone(),
        permissions: permissions.clone(),
    };

    let access_token = match key_manager
        .mint_jwt(
            &policy.app_id,
            &claims,
            &policy.signing,
            #[cfg(feature = "postgres")]
            pg_pool,
        )
        .await
    {
        Ok(jwt) => jwt,
        Err(e) => {
            log::error!("[AuthN] Failed to mint access JWT: {}", e);
            return json_resp(
                500,
                serde_json::json!({ "error": "TOKEN_SIGNING_ERROR", "message": "Failed to sign access token" }),
            );
        }
    };

    let set_cookie = should_set_refresh_cookie(policy, headers);
    let mut resp_headers = Vec::new();
    if set_cookie {
        resp_headers.push((
            "set-cookie".to_string(),
            build_refresh_set_cookie(policy, &created.refresh_token, mount_path),
        ));
    }

    let mut payload = serde_json::json!({
        "token_type": "Bearer",
        "access_token": access_token,
        "expires_in": policy.access_ttl_secs,
        "session_id": created.session_id,
        "user": {
            "id": user_id,
            "email": email,
            "email_verified": email_verified,
            "app_id": policy.app_id,
            "roles": roles,
            "permissions": permissions,
        }
    });

    // Include refresh_token in JSON unless strict cookie-only mode is configured
    if policy.delivery_mode != TokenDeliveryMode::Cookie {
        payload["refresh_token"] = serde_json::Value::String(created.refresh_token);
    }

    json_resp_with_headers(200, resp_headers, payload)
}

/// Main HTTP dispatcher for the built-in `authn` fluxcell (`/authn/*`).
#[allow(clippy::too_many_arguments)]
pub async fn handle_authn_http(
    method: &str,
    relative_path: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    internal_storage: Option<&Arc<dyn FluxStorage>>,
    db_registry: Option<&Arc<DatabaseRegistry>>,
    dynamic_state: Option<&Arc<arc_swap::ArcSwap<DynamicChassisState>>>,
    key_manager: &KeyManager,
) -> AuthnHttpResponse {
    let raw_path = relative_path.split('?').next().unwrap_or(relative_path);
    let query_str = relative_path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let clean_path = raw_path.strip_prefix("/authn").unwrap_or(raw_path);
    let clean_path = if clean_path.is_empty() { "/" } else { clean_path };

    let auth_cfg = resolve_auth_config(dynamic_state);
    let body_json: Option<serde_json::Value> = if body.is_empty() {
        None
    } else {
        serde_json::from_slice(&body).ok()
    };

    #[cfg(feature = "postgres")]
    let pg_pool = db_registry.and_then(|r| r.default_pg_pool());

    // 1. Public discovery & health endpoints (no DB/storage required)
    if method.eq_ignore_ascii_case("GET") && clean_path == "/status" {
        let routes_json: Vec<serde_json::Value> = authn_routes()
            .into_iter()
            .map(|r| {
                serde_json::json!({
                    "method": r.method,
                    "path": r.relative_path,
                    "description": r.description,
                })
            })
            .collect();
        return json_resp(
            200,
            serde_json::json!({
                "status": "ok",
                "fluxcell": "authn",
                "mount_path": "/authn",
                "routes": routes_json,
            }),
        );
    }

    if method.eq_ignore_ascii_case("GET") && clean_path == "/.well-known/jwks.json" {
        let policy = auth_cfg.resolve_for_app(None);
        let jwks = key_manager
            .get_jwks_json(
                "",
                &policy.signing,
                #[cfg(feature = "postgres")]
                pg_pool.as_ref(),
            )
            .await;
        return json_resp_with_headers(
            200,
            vec![("cache-control".to_string(), "public, max-age=300".to_string())],
            jwks,
        );
    }

    if method.eq_ignore_ascii_case("GET")
        && clean_path.starts_with("/apps/")
        && clean_path.ends_with("/.well-known/jwks.json")
    {
        let app_seg = clean_path
            .trim_start_matches("/apps/")
            .trim_end_matches("/.well-known/jwks.json")
            .trim_matches('/');
        let policy = auth_cfg.resolve_for_app(Some(app_seg));
        let jwks = key_manager
            .get_jwks_json(
                &policy.app_id,
                &policy.signing,
                #[cfg(feature = "postgres")]
                pg_pool.as_ref(),
            )
            .await;
        return json_resp_with_headers(
            200,
            vec![("cache-control".to_string(), "public, max-age=300".to_string())],
            jwks,
        );
    }

    if method.eq_ignore_ascii_case("GET") && clean_path == "/.well-known/openid-configuration" {
        let base_url = std::env::var("FLUX__BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8081".to_string());
        let base = base_url.trim_end_matches('/');
        return json_resp(
            200,
            serde_json::json!({
                "issuer": auth_cfg.signing.issuer.clone().unwrap_or_else(|| format!("{}/authn", base)),
                "jwks_uri": format!("{}/authn/.well-known/jwks.json", base),
                "token_endpoint": format!("{}/authn/login", base),
                "userinfo_endpoint": format!("{}/authn/me", base),
                "id_token_signing_alg_values_supported": ["RS256", "EdDSA", "HS256"],
                "subject_types_supported": ["public"],
            }),
        );
    }

    // Resolve app_id and policy for all authenticated/mutating endpoints
    let app_id = match resolve_app_id(&auth_cfg, &headers, body_json.as_ref()) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let policy = auth_cfg.resolve_for_app(if app_id.is_empty() { None } else { Some(&app_id) });

    // `GET /me` only needs JWT verification (stateless)
    if method.eq_ignore_ascii_case("GET") && clean_path == "/me" {
        let Some(token) = extract_bearer_token(&headers) else {
            return json_resp(
                401,
                serde_json::json!({ "error": "UNAUTHORIZED", "message": "Missing Bearer token" }),
            );
        };
        match key_manager
            .verify_jwt(
                &policy.app_id,
                &token,
                &policy.signing,
                #[cfg(feature = "postgres")]
                pg_pool.as_ref(),
            )
            .await
        {
            Ok(claims) => {
                return json_resp(
                    200,
                    serde_json::json!({
                        "sub": claims.sub,
                        "email": claims.email,
                        "email_verified": claims.email_verified,
                        "app_id": claims.app_id,
                        "org_id": claims.org_id,
                        "roles": claims.roles,
                        "permissions": claims.permissions,
                        "sid": claims.sid,
                        "exp": claims.exp,
                    }),
                );
            }
            Err(e) => {
                return json_resp(
                    401,
                    serde_json::json!({ "error": "INVALID_TOKEN", "message": e.to_string() }),
                );
            }
        }
    }

    let Some(storage) = internal_storage else {
        return json_resp(
            503,
            serde_json::json!({ "error": "STORAGE_UNAVAILABLE", "message": "internal-storage is not initialized" }),
        );
    };

    let client_ip = extract_client_ip(&headers);

    // `POST /logout` (only needs internal-storage)
    if method.eq_ignore_ascii_case("POST") && clean_path == "/logout" {
        let refresh_tok = body_json
            .as_ref()
            .and_then(|v| v.get("refresh_token").and_then(|s| s.as_str()).map(|s| s.to_string()))
            .or_else(|| extract_cookie_value(&headers, &policy.cookie_name));

        if let Some(tok) = refresh_tok {
            let _ = revoke_by_refresh_token(storage.as_ref(), &policy.app_id, &tok).await;
        }
        let mut resp_headers = Vec::new();
        if policy.delivery_mode != TokenDeliveryMode::Json {
            resp_headers.push((
                "set-cookie".to_string(),
                build_clear_refresh_cookie(&policy, "/authn"),
            ));
        }
        return json_resp_with_headers(
            200,
            resp_headers,
            serde_json::json!({ "status": "LOGGED_OUT" }),
        );
    }

    // `POST /logout-all` (verifies Bearer JWT + revokes all user sessions in internal-storage)
    if method.eq_ignore_ascii_case("POST") && clean_path == "/logout-all" {
        let Some(token) = extract_bearer_token(&headers) else {
            return json_resp(
                401,
                serde_json::json!({ "error": "UNAUTHORIZED", "message": "Missing Bearer token" }),
            );
        };
        let claims = match key_manager
            .verify_jwt(
                &policy.app_id,
                &token,
                &policy.signing,
                #[cfg(feature = "postgres")]
                pg_pool.as_ref(),
            )
            .await
        {
            Ok(c) => c,
            Err(e) => {
                return json_resp(
                    401,
                    serde_json::json!({ "error": "INVALID_TOKEN", "message": e.to_string() }),
                );
            }
        };
        let revoked = revoke_all_user_sessions(storage.as_ref(), &policy.app_id, &claims.sub)
            .await
            .unwrap_or(0);
        let mut resp_headers = Vec::new();
        if policy.delivery_mode != TokenDeliveryMode::Json {
            resp_headers.push((
                "set-cookie".to_string(),
                build_clear_refresh_cookie(&policy, "/authn"),
            ));
        }
        return json_resp_with_headers(
            200,
            resp_headers,
            serde_json::json!({ "status": "ALL_SESSIONS_REVOKED", "revoked_sessions": revoked }),
        );
    }

    // All remaining flows require PostgreSQL (`auth_users` + `auth_user_roles`)
    #[cfg(not(feature = "postgres"))]
    {
        return json_resp(
            503,
            serde_json::json!({ "error": "POSTGRES_REQUIRED", "message": "PostgreSQL feature is required for AuthN" }),
        );
    }

    #[cfg(feature = "postgres")]
    {
        let Some(pool) = pg_pool else {
            return json_resp(
                503,
                serde_json::json!({ "error": "DATABASE_UNAVAILABLE", "message": "PostgreSQL pool is not configured" }),
            );
        };

        // 2. `POST /register`
        if method.eq_ignore_ascii_case("POST") && clean_path == "/register" {
            if policy.signup_mode != SignupMode::Open {
                return json_resp(
                    403,
                    serde_json::json!({ "error": "SIGNUP_DISABLED", "message": "Public signup is disabled for this app" }),
                );
            }

            if let Ok(rl) = check_rate_limit(storage.as_ref(), "reg_ip", &policy.app_id, &client_ip, 20, 900).await {
                if !rl.allowed {
                    return json_resp(
                        429,
                        serde_json::json!({ "error": "RATE_LIMITED", "retry_after": rl.retry_after_secs }),
                    );
                }
            }

            let Some(val) = body_json.as_ref() else {
                return json_resp(400, serde_json::json!({ "error": "INVALID_BODY" }));
            };
            let email = val.get("email").and_then(|v| v.as_str()).unwrap_or("").trim();
            let password = val.get("password").and_then(|v| v.as_str()).unwrap_or("");

            if let Err(msg) = policy.validate_email(email) {
                return json_resp(400, serde_json::json!({ "error": "INVALID_EMAIL", "message": msg }));
            }
            if let Err(msg) = policy.validate_password(password) {
                return json_resp(400, serde_json::json!({ "error": "WEAK_PASSWORD", "message": msg }));
            }

            // Anti-enumeration: always return 202 Accepted whether account already exists or not
            let existing = repo::find_user_by_email(&pool, &policy.app_id, email).await.ok().flatten();
            if existing.is_none() {
                if let Ok(pw_hash) = hash_password(password.to_string()).await {
                    let verified = !policy.require_email_verification;
                    if let Ok(user) = repo::create_user(
                        &pool,
                        &policy.app_id,
                        email,
                        Some(&pw_hash),
                        "active",
                        verified,
                        &policy.default_roles,
                        &[],
                    )
                    .await
                    {
                        if policy.require_email_verification {
                            if let Ok(otp) = issue_otp(
                                storage.as_ref(),
                                &policy.app_id,
                                Some(user.id.to_string()),
                                &user.email,
                                OtpPurpose::VerifyEmail,
                                None,
                                policy.magic_link_ttl_secs,
                            )
                            .await
                            {
                                let mailer_cfg = resolve_mailer(dynamic_state, &policy.app_id);
                                let _ = send_otp_email(
                                    &mailer_cfg,
                                    &user.email,
                                    OtpPurpose::VerifyEmail,
                                    &otp,
                                    "/authn",
                                )
                                .await;
                            }
                        }
                    }
                }
            }

            return json_resp(
                202,
                serde_json::json!({
                    "status": "ACCEPTED",
                    "message": "If the request is eligible, instructions have been sent.",
                }),
            );
        }

        // 3. `GET / POST /verify-email`
        if (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("POST"))
            && clean_path == "/verify-email"
        {
            let token_opt = extract_query_param(query_str, "token").or_else(|| {
                body_json
                    .as_ref()
                    .and_then(|v| v.get("token").and_then(|s| s.as_str()).map(|s| s.to_string()))
            });
            let email_opt = body_json
                .as_ref()
                .and_then(|v| v.get("email").and_then(|s| s.as_str()).map(|s| s.to_string()));
            let code_opt = body_json
                .as_ref()
                .and_then(|v| v.get("code").and_then(|s| s.as_str()).map(|s| s.to_string()));

            let redeemed = if let Some(tok) = token_opt {
                redeem_otp_token(storage.as_ref(), &policy.app_id, OtpPurpose::VerifyEmail, &tok)
                    .await
                    .ok()
                    .flatten()
            } else if let (Some(email), Some(code)) = (email_opt, code_opt) {
                redeem_otp_code(
                    storage.as_ref(),
                    &policy.app_id,
                    OtpPurpose::VerifyEmail,
                    &email,
                    &code,
                    policy.magic_link_ttl_secs,
                )
                .await
                .ok()
                .flatten()
            } else {
                None
            };

            let Some(rec) = redeemed else {
                return json_resp(
                    401,
                    serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP", "message": "Verification token or code is invalid or expired." }),
                );
            };

            if let Ok(Some(user)) = repo::find_user_by_email(&pool, &policy.app_id, &rec.email).await {
                let _ = repo::mark_email_verified(&pool, user.id).await;
                return json_resp(
                    200,
                    serde_json::json!({
                        "status": "EMAIL_VERIFIED",
                        "user_id": user.id.to_string(),
                        "email": user.email,
                    }),
                );
            }

            return json_resp(
                401,
                serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP", "message": "Account not found." }),
            );
        }

        // 4. `POST /login` (constant-time Argon2id + anti-enumeration + lockout)
        if method.eq_ignore_ascii_case("POST") && clean_path == "/login" {
            if !policy.allow_password_login {
                return json_resp(
                    403,
                    serde_json::json!({ "error": "PASSWORD_LOGIN_DISABLED", "message": "Password login is disabled for this app" }),
                );
            }

            if let Ok(rl) = check_rate_limit(storage.as_ref(), "login_ip", &policy.app_id, &client_ip, 10, 60).await {
                if !rl.allowed {
                    return json_resp(
                        429,
                        serde_json::json!({ "error": "RATE_LIMITED", "retry_after": rl.retry_after_secs }),
                    );
                }
            }

            let Some(val) = body_json.as_ref() else {
                return json_resp(400, serde_json::json!({ "error": "INVALID_BODY" }));
            };
            let email = val.get("email").and_then(|v| v.as_str()).unwrap_or("").trim();
            let password = val.get("password").and_then(|v| v.as_str()).unwrap_or("");
            if email.is_empty() || password.is_empty() {
                return json_resp(
                    401,
                    serde_json::json!({ "error": "INVALID_CREDENTIALS", "message": "Invalid email or password." }),
                );
            }

            let user_opt = repo::find_user_by_email(&pool, &policy.app_id, email)
                .await
                .ok()
                .flatten();

            let eligible_for_hash = user_opt
                .as_ref()
                .filter(|u| u.status == "active" && !u.is_locked())
                .and_then(|u| u.password_hash.clone());

            // Always execute Argon2id verification (against dummy hash if user missing/locked/disabled)
            let password_ok = verify_password_constant_time(password.to_string(), eligible_for_hash)
                .await
                .unwrap_or(false);

            let Some(user) = user_opt else {
                return json_resp(
                    401,
                    serde_json::json!({ "error": "INVALID_CREDENTIALS", "message": "Invalid email or password." }),
                );
            };

            if !password_ok || user.status != "active" || user.is_locked() {
                if user.status == "active" && !user.is_locked() {
                    let _ = repo::record_failed_login(
                        &pool,
                        user.id,
                        policy.max_failed_logins,
                        policy.lockout_duration_secs,
                    )
                    .await;
                }
                return json_resp(
                    401,
                    serde_json::json!({ "error": "INVALID_CREDENTIALS", "message": "Invalid email or password." }),
                );
            }

            if policy.require_email_verification && !user.is_verified() {
                return json_resp(
                    401,
                    serde_json::json!({ "error": "INVALID_CREDENTIALS", "message": "Invalid email or password." }),
                );
            }

            let _ = repo::reset_failed_logins(&pool, user.id).await;
            let user_id_str = user.id.to_string();
            let rp = repo::load_user_roles(&pool, &policy.app_id, &user_id_str, &policy.default_roles)
                .await
                .unwrap_or_default();

            return issue_session_response(
                storage.as_ref(),
                key_manager,
                Some(&pool),
                &policy,
                &headers,
                &user_id_str,
                &user.email,
                user.is_verified(),
                user.org_id(),
                rp.roles,
                rp.permissions,
                "/authn",
            )
            .await;
        }

        // 5. `POST /refresh` (rotation + replay family revocation + fresh auth_user_roles)
        if method.eq_ignore_ascii_case("POST") && clean_path == "/refresh" {
            let refresh_tok = body_json
                .as_ref()
                .and_then(|v| v.get("refresh_token").and_then(|s| s.as_str()).map(|s| s.to_string()))
                .or_else(|| extract_cookie_value(&headers, &policy.cookie_name));

            let Some(tok) = refresh_tok else {
                return json_resp(
                    401,
                    serde_json::json!({ "error": "MISSING_REFRESH_TOKEN", "message": "Refresh token is required." }),
                );
            };

            match rotate_refresh_token(storage.as_ref(), &policy.app_id, &tok, policy.refresh_ttl_secs).await {
                Ok(RefreshOutcome::Rotated {
                    session_id,
                    user_id,
                    new_refresh_token,
                    ..
                }) => {
                    let Ok(uid) = Uuid::parse_str(&user_id) else {
                        return json_resp(401, serde_json::json!({ "error": "INVALID_SESSION" }));
                    };
                    let Some(user) = repo::find_user_by_id(&pool, &policy.app_id, uid)
                        .await
                        .ok()
                        .flatten()
                    else {
                        return json_resp(401, serde_json::json!({ "error": "INVALID_SESSION" }));
                    };
                    if user.status != "active" {
                        let _ = revoke_all_user_sessions(storage.as_ref(), &policy.app_id, &user_id).await;
                        return json_resp(401, serde_json::json!({ "error": "ACCOUNT_DISABLED" }));
                    }

                    let rp = repo::load_user_roles(&pool, &policy.app_id, &user_id, &policy.default_roles)
                        .await
                        .unwrap_or_default();

                    let now = now_unix_secs();
                    let claims = AccessTokenClaims {
                        iss: policy.signing.issuer.clone(),
                        sub: user_id.clone(),
                        aud: policy.signing.audience.clone(),
                        iat: now,
                        nbf: now,
                        exp: now.saturating_add(policy.access_ttl_secs),
                        jti: Uuid::now_v7().to_string(),
                        sid: session_id.clone(),
                        email: user.email.clone(),
                        email_verified: user.is_verified(),
                        app_id: if policy.app_id.is_empty() {
                            None
                        } else {
                            Some(policy.app_id.clone())
                        },
                        org_id: user.org_id(),
                        roles: rp.roles.clone(),
                        permissions: rp.permissions.clone(),
                    };

                    let access_token = match key_manager
                        .mint_jwt(&policy.app_id, &claims, &policy.signing, Some(&pool))
                        .await
                    {
                        Ok(jwt) => jwt,
                        Err(_) => {
                            return json_resp(500, serde_json::json!({ "error": "TOKEN_SIGNING_ERROR" }));
                        }
                    };

                    let mut resp_headers = Vec::new();
                    if should_set_refresh_cookie(&policy, &headers) {
                        resp_headers.push((
                            "set-cookie".to_string(),
                            build_refresh_set_cookie(&policy, &new_refresh_token, "/authn"),
                        ));
                    }
                    let mut payload = serde_json::json!({
                        "token_type": "Bearer",
                        "access_token": access_token,
                        "expires_in": policy.access_ttl_secs,
                        "session_id": session_id,
                        "user": {
                            "id": user_id,
                            "email": user.email,
                            "email_verified": user.is_verified(),
                            "app_id": policy.app_id,
                            "roles": rp.roles,
                            "permissions": rp.permissions,
                        }
                    });
                    if policy.delivery_mode != TokenDeliveryMode::Cookie {
                        payload["refresh_token"] = serde_json::Value::String(new_refresh_token);
                    }
                    return json_resp_with_headers(200, resp_headers, payload);
                }
                Ok(RefreshOutcome::ReusedCompromised { .. }) => {
                    return json_resp(
                        401,
                        serde_json::json!({
                            "error": "REFRESH_TOKEN_REUSED",
                            "message": "Refresh token replay detected; session family revoked.",
                        }),
                    );
                }
                _ => {
                    return json_resp(
                        401,
                        serde_json::json!({ "error": "INVALID_REFRESH_TOKEN", "message": "Refresh token is invalid or expired." }),
                    );
                }
            }
        }

        // 6. `POST /password/forgot`
        if method.eq_ignore_ascii_case("POST") && clean_path == "/password/forgot" {
            if let Ok(rl) = check_rate_limit(storage.as_ref(), "pwforgot_ip", &policy.app_id, &client_ip, 20, 900).await {
                if !rl.allowed {
                    return json_resp(
                        429,
                        serde_json::json!({ "error": "RATE_LIMITED", "retry_after": rl.retry_after_secs }),
                    );
                }
            }
            if let Some(email) = body_json
                .as_ref()
                .and_then(|v| v.get("email").and_then(|s| s.as_str()))
            {
                let email = email.trim();
                if policy.validate_email(email).is_ok() {
                    let rl_ok = check_rate_limit(storage.as_ref(), "pwforgot_email", &policy.app_id, email, 5, 900)
                        .await
                        .map(|r| r.allowed)
                        .unwrap_or(true);
                    if rl_ok {
                        if let Ok(Some(user)) = repo::find_user_by_email(&pool, &policy.app_id, email).await {
                            if user.status != "disabled" {
                                if let Ok(otp) = issue_otp(
                                    storage.as_ref(),
                                    &policy.app_id,
                                    Some(user.id.to_string()),
                                    &user.email,
                                    OtpPurpose::PasswordReset,
                                    None,
                                    policy.magic_link_ttl_secs,
                                )
                                .await
                                {
                                    let mailer_cfg = resolve_mailer(dynamic_state, &policy.app_id);
                                    let _ = send_otp_email(
                                        &mailer_cfg,
                                        &user.email,
                                        OtpPurpose::PasswordReset,
                                        &otp,
                                        "/authn",
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            }

            return json_resp(
                202,
                serde_json::json!({
                    "status": "ACCEPTED",
                    "message": "If the request is eligible, instructions have been sent.",
                }),
            );
        }

        // 7. `POST /password/reset`
        if method.eq_ignore_ascii_case("POST") && clean_path == "/password/reset" {
            let Some(val) = body_json.as_ref() else {
                return json_resp(400, serde_json::json!({ "error": "INVALID_BODY" }));
            };
            let new_password = val.get("new_password").or_else(|| val.get("password")).and_then(|s| s.as_str()).unwrap_or("");
            if let Err(msg) = policy.validate_password(new_password) {
                return json_resp(400, serde_json::json!({ "error": "WEAK_PASSWORD", "message": msg }));
            }

            let token_opt = val.get("token").and_then(|s| s.as_str()).map(|s| s.to_string());
            let email_opt = val.get("email").and_then(|s| s.as_str()).map(|s| s.to_string());
            let code_opt = val.get("code").and_then(|s| s.as_str()).map(|s| s.to_string());

            let redeemed = if let Some(tok) = token_opt {
                redeem_otp_token(storage.as_ref(), &policy.app_id, OtpPurpose::PasswordReset, &tok)
                    .await
                    .ok()
                    .flatten()
            } else if let (Some(email), Some(code)) = (email_opt, code_opt) {
                redeem_otp_code(
                    storage.as_ref(),
                    &policy.app_id,
                    OtpPurpose::PasswordReset,
                    &email,
                    &code,
                    policy.magic_link_ttl_secs,
                )
                .await
                .ok()
                .flatten()
            } else {
                None
            };

            let Some(rec) = redeemed else {
                return json_resp(
                    401,
                    serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP", "message": "Password reset token or code is invalid or expired." }),
                );
            };

            let Some(user) = repo::find_user_by_email(&pool, &policy.app_id, &rec.email)
                .await
                .ok()
                .flatten()
            else {
                return json_resp(401, serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP" }));
            };

            let Ok(pw_hash) = hash_password(new_password.to_string()).await else {
                return json_resp(500, serde_json::json!({ "error": "HASH_ERROR" }));
            };
            if repo::update_password(&pool, user.id, &pw_hash).await.is_err() {
                return json_resp(500, serde_json::json!({ "error": "DATABASE_ERROR" }));
            }

            // Revoke all existing sessions after password change
            let _ = revoke_all_user_sessions(storage.as_ref(), &policy.app_id, &user.id.to_string()).await;

            return json_resp(
                200,
                serde_json::json!({
                    "status": "PASSWORD_RESET",
                    "message": "Password updated and all existing sessions revoked.",
                }),
            );
        }

        // 8. `POST /magic-link/request`
        if method.eq_ignore_ascii_case("POST") && clean_path == "/magic-link/request" {
            if !policy.allow_magic_link_login {
                return json_resp(
                    403,
                    serde_json::json!({ "error": "MAGIC_LINK_DISABLED", "message": "Magic-link sign-in is disabled for this app" }),
                );
            }
            if let Ok(rl) = check_rate_limit(storage.as_ref(), "ml_ip", &policy.app_id, &client_ip, 20, 900).await {
                if !rl.allowed {
                    return json_resp(
                        429,
                        serde_json::json!({ "error": "RATE_LIMITED", "retry_after": rl.retry_after_secs }),
                    );
                }
            }

            if let Some(val) = body_json.as_ref() {
                let email = val.get("email").and_then(|s| s.as_str()).unwrap_or("").trim();
                let redirect_uri = val.get("redirect_uri").and_then(|s| s.as_str()).map(|s| s.to_string());
                if policy.validate_email(email).is_ok() {
                    let rl_ok = check_rate_limit(storage.as_ref(), "ml_email", &policy.app_id, email, 5, 900)
                        .await
                        .map(|r| r.allowed)
                        .unwrap_or(true);
                    if rl_ok {
                        let existing = repo::find_user_by_email(&pool, &policy.app_id, email)
                            .await
                            .ok()
                            .flatten();
                        let eligible = match (&existing, policy.signup_mode) {
                            (Some(u), _) => u.status != "disabled",
                            (None, SignupMode::Open) => true,
                            (None, _) => false,
                        };
                        if eligible {
                            if let Ok(otp) = issue_otp(
                                storage.as_ref(),
                                &policy.app_id,
                                existing.as_ref().map(|u| u.id.to_string()),
                                email,
                                OtpPurpose::MagicLogin,
                                redirect_uri,
                                policy.magic_link_ttl_secs,
                            )
                            .await
                            {
                                let mailer_cfg = resolve_mailer(dynamic_state, &policy.app_id);
                                let _ = send_otp_email(
                                    &mailer_cfg,
                                    email,
                                    OtpPurpose::MagicLogin,
                                    &otp,
                                    "/authn",
                                )
                                .await;
                            }
                        }
                    }
                }
            }

            return json_resp(
                202,
                serde_json::json!({
                    "status": "ACCEPTED",
                    "message": "If the request is eligible, instructions have been sent.",
                }),
            );
        }

        // 9. `GET / POST /magic-link/verify`
        if (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("POST"))
            && clean_path == "/magic-link/verify"
        {
            let token_opt = extract_query_param(query_str, "token").or_else(|| {
                body_json
                    .as_ref()
                    .and_then(|v| v.get("token").and_then(|s| s.as_str()).map(|s| s.to_string()))
            });
            let email_opt = body_json
                .as_ref()
                .and_then(|v| v.get("email").and_then(|s| s.as_str()).map(|s| s.to_string()));
            let code_opt = body_json
                .as_ref()
                .and_then(|v| v.get("code").and_then(|s| s.as_str()).map(|s| s.to_string()));

            let redeemed = if let Some(tok) = token_opt {
                redeem_otp_token(storage.as_ref(), &policy.app_id, OtpPurpose::MagicLogin, &tok)
                    .await
                    .ok()
                    .flatten()
            } else if let (Some(email), Some(code)) = (email_opt, code_opt) {
                redeem_otp_code(
                    storage.as_ref(),
                    &policy.app_id,
                    OtpPurpose::MagicLogin,
                    &email,
                    &code,
                    policy.magic_link_ttl_secs,
                )
                .await
                .ok()
                .flatten()
            } else {
                None
            };

            let Some(rec) = redeemed else {
                return json_resp(
                    401,
                    serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP", "message": "Magic-link token or code is invalid or expired." }),
                );
            };

            let user = match repo::find_user_by_email(&pool, &policy.app_id, &rec.email)
                .await
                .ok()
                .flatten()
            {
                Some(u) => {
                    if u.status == "disabled" {
                        return json_resp(401, serde_json::json!({ "error": "ACCOUNT_DISABLED" }));
                    }
                    let _ = repo::mark_email_verified(&pool, u.id).await;
                    u
                }
                None => {
                    if policy.signup_mode != SignupMode::Open {
                        return json_resp(401, serde_json::json!({ "error": "SIGNUP_DISABLED" }));
                    }
                    match repo::create_user(
                        &pool,
                        &policy.app_id,
                        &rec.email,
                        None,
                        "active",
                        true,
                        &policy.default_roles,
                        &[],
                    )
                    .await
                    {
                        Ok(u) => u,
                        Err(_) => {
                            return json_resp(500, serde_json::json!({ "error": "USER_CREATE_ERROR" }));
                        }
                    }
                }
            };

            let user_id_str = user.id.to_string();
            let rp = repo::load_user_roles(&pool, &policy.app_id, &user_id_str, &policy.default_roles)
                .await
                .unwrap_or_default();

            return issue_session_response(
                storage.as_ref(),
                key_manager,
                Some(&pool),
                &policy,
                &headers,
                &user_id_str,
                &user.email,
                true,
                user.org_id(),
                rp.roles,
                rp.permissions,
                "/authn",
            )
            .await;
        }
    }

    json_resp(
        404,
        serde_json::json!({ "error": "NOT_FOUND", "message": format!("Unknown AuthN route: {} {}", method, clean_path) }),
    )
}
