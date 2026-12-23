//! AuthN Fluxcell HTTP Handlers (`/authn/*`)
//!
//! Completely decoupled from runtime internals via `AuthHost` — unit-testable in isolation
//! with an in-memory `MockAuthHost`.

use uuid::Uuid;

use crate::dto::{
    build_clear_refresh_cookie, build_refresh_set_cookie, extract_cookie_value,
    should_set_refresh_cookie, AccessTokenClaims, AuthPolicySnapshot, SignupMode,
    TokenDeliveryMode,
};
use crate::host::{AuthHost, CreateUserInput, RefreshOutcome};
use crate::templates::{render_otp_email, OtpPurpose};

pub type AuthnHttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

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

fn extract_client_ip(headers: &[(String, String)]) -> String {
    let trust_proxy = std::env::var("FLUX_TRUST_PROXY_HEADERS")
        .ok()
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);

    if trust_proxy {
        for target in ["cf-connecting-ip", "x-real-ip", "x-forwarded-for"] {
            if let Some(val) = extract_header(headers, target) {
                let first = val.split(',').next().unwrap_or("").trim();
                if !first.is_empty() {
                    return first.to_string();
                }
            }
        }
    }
    if let Some(peer) = extract_header(headers, "x-spectra-peer-ip") {
        return peer;
    }
    "unknown".to_string()
}

fn extract_bearer_token(headers: &[(String, String)]) -> Option<String> {
    let auth = extract_header(headers, "authorization")?;
    let stripped = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))?;
    let tok = stripped.trim();
    if tok.is_empty() { None } else { Some(tok.to_string()) }
}

fn resolve_app_id(
    host: &dyn AuthHost,
    headers: &[(String, String)],
    body_json: Option<&serde_json::Value>,
) -> Result<String, AuthnHttpResponse> {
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
            if !host.is_known_app(&app_id) {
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

#[allow(clippy::too_many_arguments)]
async fn issue_session_response(
    host: &dyn AuthHost,
    policy: &AuthPolicySnapshot,
    headers: &[(String, String)],
    user_id: &str,
    email: &str,
    email_verified: bool,
    org_id: Option<String>,
    roles: Vec<String>,
    permissions: Vec<String>,
) -> AuthnHttpResponse {
    let ip = Some(extract_client_ip(headers));
    let ua = extract_header(headers, "user-agent");

    let created = match host
        .create_session(&policy.app_id, user_id, policy.refresh_ttl_secs, ip, ua)
        .await
    {
        Ok(s) => s,
        Err(e) => return json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
    };

    let now = host.now_unix_secs();
    let claims = AccessTokenClaims {
        iss: policy.issuer.clone(),
        sub: user_id.to_string(),
        aud: policy.audience.clone(),
        iat: now,
        nbf: now,
        exp: now.saturating_add(policy.access_ttl_secs),
        jti: Uuid::now_v7().to_string(),
        sid: created.session_id.clone(),
        email: email.to_string(),
        email_verified,
        app_id: if policy.app_id.is_empty() { None } else { Some(policy.app_id.clone()) },
        org_id,
        roles: roles.clone(),
        permissions: permissions.clone(),
    };

    let access_token = match host.mint_jwt(&policy.app_id, &claims).await {
        Ok(jwt) => jwt,
        Err(e) => return json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
    };

    let mut resp_headers = Vec::new();
    if should_set_refresh_cookie(policy, headers) {
        resp_headers.push((
            "set-cookie".to_string(),
            build_refresh_set_cookie(policy, &created.refresh_token, "/authn"),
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

    if policy.delivery_mode != TokenDeliveryMode::Cookie {
        payload["refresh_token"] = serde_json::Value::String(created.refresh_token);
    }

    json_resp_with_headers(200, resp_headers, payload)
}

/// Main HTTP dispatcher for `/authn/*`.
pub async fn handle_http(
    host: &dyn AuthHost,
    method: &str,
    relative_path: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> AuthnHttpResponse {
    let raw_path = relative_path.split('?').next().unwrap_or(relative_path);
    let query_str = relative_path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let clean_path = raw_path.strip_prefix("/authn").unwrap_or(raw_path);
    let clean_path = if clean_path.is_empty() { "/" } else { clean_path };

    let body_json: Option<serde_json::Value> = if body.is_empty() {
        None
    } else {
        serde_json::from_slice(&body).ok()
    };

    // 1. Public discovery & health endpoints
    if method.eq_ignore_ascii_case("GET") && clean_path == "/status" {
        let routes_json: Vec<serde_json::Value> = crate::authn_routes()
            .into_iter()
            .map(|r| serde_json::json!({ "method": r.method, "path": r.path, "description": r.description }))
            .collect();
        return json_resp(
            200,
            serde_json::json!({
                "status": "ok",
                "fluxcell": "authn",
                "mount_path": "/authn",
                "routes": routes_json,
                "subscriptions": crate::authn_subscriptions(),
            }),
        );
    }

    if method.eq_ignore_ascii_case("GET") && clean_path == "/.well-known/jwks.json" {
        let jwks = host.get_jwks("").await;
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
        let jwks = host.get_jwks(app_seg).await;
        return json_resp_with_headers(
            200,
            vec![("cache-control".to_string(), "public, max-age=300".to_string())],
            jwks,
        );
    }

    if method.eq_ignore_ascii_case("GET") && clean_path == "/.well-known/openid-configuration" {
        let policy = host.resolve_policy(None);
        let oidc = crate::get_openid_configuration(&host.default_base_url(), policy.issuer.as_deref());
        return json_resp(200, oidc);
    }

    // Resolve app & policy
    let app_id = match resolve_app_id(host, &headers, body_json.as_ref()) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let policy = host.resolve_policy(if app_id.is_empty() { None } else { Some(&app_id) });
    let client_ip = extract_client_ip(&headers);

    // 2. `GET /policy` (public per-app auth policy discovery for frontend login/signup UIs)
    if method.eq_ignore_ascii_case("GET") && clean_path == "/policy" {
        return json_resp(
            200,
            serde_json::json!({
                "app_id": policy.app_id,
                "signup_mode": policy.signup_mode,
                "require_email_verification": policy.require_email_verification,
                "password_min_length": policy.password_min_length,
                "password_max_length": policy.password_max_length,
                "methods": {
                    "password": policy.allow_password_login,
                    "magic_link": policy.allow_magic_link_login,
                    "passkeys": policy.passkeys_enabled,
                },
                "passkeys": if policy.passkeys_enabled {
                    serde_json::json!({
                        "rp_id": policy.passkeys_rp_id,
                        "rp_name": policy.passkeys_rp_name,
                        "user_verification": policy.passkeys_user_verification,
                    })
                } else {
                    serde_json::Value::Null
                }
            }),
        );
    }

    // 2b. `GET /me`
    if method.eq_ignore_ascii_case("GET") && clean_path == "/me" {
        let Some(token) = extract_bearer_token(&headers) else {
            return json_resp(401, serde_json::json!({ "error": "UNAUTHORIZED", "message": "Missing Bearer token" }));
        };
        return match host.verify_jwt(&policy.app_id, &token).await {
            Ok(claims) => json_resp(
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
            ),
            Err(e) => json_resp(401, serde_json::json!({ "error": "INVALID_TOKEN", "message": e.message })),
        };
    }

    // 3. `POST /logout`
    if method.eq_ignore_ascii_case("POST") && clean_path == "/logout" {
        let refresh_tok = body_json
            .as_ref()
            .and_then(|v| v.get("refresh_token").and_then(|s| s.as_str()).map(|s| s.to_string()))
            .or_else(|| extract_cookie_value(&headers, &policy.cookie_name));
        if let Some(tok) = refresh_tok {
            let _ = host.revoke_refresh(&policy.app_id, &tok).await;
        }
        let mut resp_headers = Vec::new();
        if policy.delivery_mode != TokenDeliveryMode::Json {
            resp_headers.push(("set-cookie".to_string(), build_clear_refresh_cookie(&policy, "/authn")));
        }
        return json_resp_with_headers(200, resp_headers, serde_json::json!({ "status": "LOGGED_OUT" }));
    }

    // 4. `POST /logout-all`
    if method.eq_ignore_ascii_case("POST") && clean_path == "/logout-all" {
        let Some(token) = extract_bearer_token(&headers) else {
            return json_resp(401, serde_json::json!({ "error": "UNAUTHORIZED", "message": "Missing Bearer token" }));
        };
        let claims = match host.verify_jwt(&policy.app_id, &token).await {
            Ok(c) => c,
            Err(e) => return json_resp(401, serde_json::json!({ "error": "INVALID_TOKEN", "message": e.message })),
        };
        let revoked = host.revoke_all_sessions(&policy.app_id, &claims.sub).await.unwrap_or(0);
        let mut resp_headers = Vec::new();
        if policy.delivery_mode != TokenDeliveryMode::Json {
            resp_headers.push(("set-cookie".to_string(), build_clear_refresh_cookie(&policy, "/authn")));
        }
        return json_resp_with_headers(
            200,
            resp_headers,
            serde_json::json!({ "status": "ALL_SESSIONS_REVOKED", "revoked_sessions": revoked }),
        );
    }

    // 5. `POST /register`
    if method.eq_ignore_ascii_case("POST") && clean_path == "/register" {
        if policy.signup_mode != SignupMode::Open {
            return json_resp(403, serde_json::json!({ "error": "SIGNUP_DISABLED", "message": "Public signup is disabled for this app" }));
        }
        if let Ok(rl) = host.check_rate_limit("reg_ip", &policy.app_id, &client_ip, 20, 900).await {
            if !rl.allowed {
                return json_resp(429, serde_json::json!({ "error": "RATE_LIMITED", "retry_after": rl.retry_after_secs }));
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

        let existing = match host.find_user_by_email(&policy.app_id, email).await {
            Ok(u) => u,
            Err(e) => return json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
        };
        if existing.is_none() {
            if let Ok(pw_hash) = host.hash_password(password.to_string()).await {
                if let Ok(user) = host
                    .create_user(CreateUserInput {
                        app_id: policy.app_id.clone(),
                        email: email.to_string(),
                        password_hash: Some(pw_hash),
                        status: "active".to_string(),
                        verified: !policy.require_email_verification,
                        default_roles: policy.default_roles.clone(),
                    })
                    .await
                {
                    if policy.require_email_verification {
                        if let Ok(otp) = host
                            .issue_otp(&policy.app_id, Some(user.id.clone()), &user.email, OtpPurpose::VerifyEmail, None, policy.otp_ttl_secs)
                            .await
                        {
                            let branding = host.app_branding(&policy.app_id);
                            let rendered = render_otp_email(&branding, &user.email, OtpPurpose::VerifyEmail, &otp.token, &otp.code, otp.ttl_secs, "/authn");
                            let _ = host.send_email(&policy.app_id, &user.email, &rendered.subject, &rendered.html_body, &rendered.text_body).await;
                        }
                    }
                }
            }
        }
        return json_resp(202, serde_json::json!({ "status": "ACCEPTED", "message": "If the request is eligible, instructions have been sent." }));
    }

    // 6. `GET / POST /verify-email`
    if (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("POST")) && clean_path == "/verify-email" {
        let token_opt = extract_query_param(query_str, "token")
            .or_else(|| body_json.as_ref().and_then(|v| v.get("token").and_then(|s| s.as_str()).map(|s| s.to_string())));
        let email_opt = body_json.as_ref().and_then(|v| v.get("email").and_then(|s| s.as_str()).map(|s| s.to_string()));
        let code_opt = body_json.as_ref().and_then(|v| v.get("code").and_then(|s| s.as_str()).map(|s| s.to_string()));

        let redeemed = if let Some(tok) = token_opt {
            host.redeem_otp_token(&policy.app_id, OtpPurpose::VerifyEmail, &tok).await.ok().flatten()
        } else if let (Some(email), Some(code)) = (email_opt, code_opt) {
            host.redeem_otp_code(&policy.app_id, OtpPurpose::VerifyEmail, &email, &code, policy.otp_ttl_secs).await.ok().flatten()
        } else {
            None
        };

        let Some(rec) = redeemed else {
            return json_resp(401, serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP", "message": "Verification token or code is invalid or expired." }));
        };
        if let Ok(Some(user)) = host.find_user_by_email(&policy.app_id, &rec.email).await {
            let _ = host.mark_email_verified(&user.id).await;
            return json_resp(200, serde_json::json!({ "status": "EMAIL_VERIFIED", "user_id": user.id, "email": user.email }));
        }
        return json_resp(401, serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP", "message": "Account not found." }));
    }

    // 7. `POST /login` (constant-time Argon2id + anti-enumeration + lockout)
    if method.eq_ignore_ascii_case("POST") && clean_path == "/login" {
        if !policy.allow_password_login {
            return json_resp(403, serde_json::json!({ "error": "PASSWORD_LOGIN_DISABLED", "message": "Password login is disabled for this app" }));
        }
        if let Ok(rl) = host.check_rate_limit("login_ip", &policy.app_id, &client_ip, 10, 60).await {
            if !rl.allowed {
                return json_resp(429, serde_json::json!({ "error": "RATE_LIMITED", "retry_after": rl.retry_after_secs }));
            }
        }
        let Some(val) = body_json.as_ref() else {
            return json_resp(400, serde_json::json!({ "error": "INVALID_BODY" }));
        };
        let email = val.get("email").and_then(|v| v.as_str()).unwrap_or("").trim();
        let password = val.get("password").and_then(|v| v.as_str()).unwrap_or("");
        if email.is_empty() || password.is_empty() {
            return json_resp(401, serde_json::json!({ "error": "INVALID_CREDENTIALS", "message": "Invalid email or password." }));
        }

        let user_opt = match host.find_user_by_email(&policy.app_id, email).await {
            Ok(u) => u,
            Err(e) => return json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
        };
        let eligible_hash = user_opt
            .as_ref()
            .filter(|u| u.status == "active" && !u.is_locked)
            .and_then(|u| u.password_hash.clone());

        let password_ok = host.verify_password_ct(password.to_string(), eligible_hash).await.unwrap_or(false);

        let Some(user) = user_opt else {
            return json_resp(401, serde_json::json!({ "error": "INVALID_CREDENTIALS", "message": "Invalid email or password." }));
        };
        if !password_ok || user.status != "active" || user.is_locked {
            if user.status == "active" && !user.is_locked {
                let _ = host.record_failed_login(&user.id, policy.max_failed_logins, policy.lockout_duration_secs).await;
            }
            return json_resp(401, serde_json::json!({ "error": "INVALID_CREDENTIALS", "message": "Invalid email or password." }));
        }
        if policy.require_email_verification && !user.email_verified {
            return json_resp(401, serde_json::json!({ "error": "INVALID_CREDENTIALS", "message": "Invalid email or password." }));
        }

        let _ = host.reset_failed_logins(&user.id).await;
        let (roles, explicit_perms) = host
            .load_user_roles(&policy.app_id, &user.id, &policy.default_roles)
            .await
            .unwrap_or_else(|_| (policy.default_roles.clone(), Vec::new()));
        let permissions = policy.expand_permissions(&roles, explicit_perms);

        return issue_session_response(
            host,
            &policy,
            &headers,
            &user.id,
            &user.email,
            user.email_verified,
            user.org_id,
            roles,
            permissions,
        )
        .await;
    }

    // 8. `POST /refresh`
    if method.eq_ignore_ascii_case("POST") && clean_path == "/refresh" {
        let body_tok = body_json
            .as_ref()
            .and_then(|v| v.get("refresh_token").and_then(|s| s.as_str()).map(|s| s.to_string()));
        let using_cookie = body_tok.is_none();
        if using_cookie {
            if let Some(sfs) = extract_header(&headers, "sec-fetch-site") {
                if sfs.eq_ignore_ascii_case("cross-site") {
                    return json_resp(
                        403,
                        serde_json::json!({
                            "error": "CSRF_ORIGIN_DENIED",
                            "error_code": "FLUX-SEC-0006",
                            "message": "Cross-site cookie refresh request rejected."
                        }),
                    );
                }
            }
        }
        let refresh_tok = body_tok.or_else(|| extract_cookie_value(&headers, &policy.cookie_name));
        let Some(tok) = refresh_tok else {
            return json_resp(401, serde_json::json!({ "error": "MISSING_REFRESH_TOKEN", "message": "Refresh token is required." }));
        };

        return match host.rotate_refresh(&policy.app_id, &tok, policy.refresh_ttl_secs).await {
            Ok(RefreshOutcome::Rotated { session_id, user_id, new_refresh_token }) => {
                let Some(user) = host.find_user_by_id(&policy.app_id, &user_id).await.ok().flatten() else {
                    return json_resp(401, serde_json::json!({ "error": "INVALID_SESSION" }));
                };
                if user.status != "active" {
                    let _ = host.revoke_all_sessions(&policy.app_id, &user_id).await;
                    return json_resp(401, serde_json::json!({ "error": "ACCOUNT_DISABLED" }));
                }
                let (roles, explicit_perms) = host
                    .load_user_roles(&policy.app_id, &user_id, &policy.default_roles)
                    .await
                    .unwrap_or_else(|_| (policy.default_roles.clone(), Vec::new()));
                let permissions = policy.expand_permissions(&roles, explicit_perms);

                let now = host.now_unix_secs();
                let claims = AccessTokenClaims {
                    iss: policy.issuer.clone(),
                    sub: user_id.clone(),
                    aud: policy.audience.clone(),
                    iat: now,
                    nbf: now,
                    exp: now.saturating_add(policy.access_ttl_secs),
                    jti: Uuid::now_v7().to_string(),
                    sid: session_id.clone(),
                    email: user.email.clone(),
                    email_verified: user.email_verified,
                    app_id: if policy.app_id.is_empty() { None } else { Some(policy.app_id.clone()) },
                    org_id: user.org_id,
                    roles: roles.clone(),
                    permissions: permissions.clone(),
                };
                let access_token = match host.mint_jwt(&policy.app_id, &claims).await {
                    Ok(jwt) => jwt,
                    Err(e) => return json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
                };
                let mut resp_headers = Vec::new();
                if should_set_refresh_cookie(&policy, &headers) {
                    resp_headers.push(("set-cookie".to_string(), build_refresh_set_cookie(&policy, &new_refresh_token, "/authn")));
                }
                let mut payload = serde_json::json!({
                    "token_type": "Bearer",
                    "access_token": access_token,
                    "expires_in": policy.access_ttl_secs,
                    "session_id": session_id,
                    "user": {
                        "id": user_id,
                        "email": user.email,
                        "email_verified": user.email_verified,
                        "app_id": policy.app_id,
                        "roles": roles,
                        "permissions": permissions,
                    }
                });
                if policy.delivery_mode != TokenDeliveryMode::Cookie {
                    payload["refresh_token"] = serde_json::Value::String(new_refresh_token);
                }
                json_resp_with_headers(200, resp_headers, payload)
            }
            Ok(RefreshOutcome::ReusedCompromised) => json_resp(
                401,
                serde_json::json!({ "error": "REFRESH_TOKEN_REUSED", "message": "Refresh token replay detected; session family revoked." }),
            ),
            _ => json_resp(401, serde_json::json!({ "error": "INVALID_REFRESH_TOKEN", "message": "Refresh token is invalid or expired." })),
        };
    }

    // 9. `POST /password/forgot`
    if method.eq_ignore_ascii_case("POST") && clean_path == "/password/forgot" {
        if let Ok(rl) = host.check_rate_limit("pwforgot_ip", &policy.app_id, &client_ip, 20, 900).await {
            if !rl.allowed {
                return json_resp(429, serde_json::json!({ "error": "RATE_LIMITED", "retry_after": rl.retry_after_secs }));
            }
        }
        if let Some(email) = body_json.as_ref().and_then(|v| v.get("email").and_then(|s| s.as_str())) {
            let email = email.trim();
            if policy.validate_email(email).is_ok() {
                let rl_ok = host.check_rate_limit("pwforgot_email", &policy.app_id, email, 5, 900).await.map(|r| r.allowed).unwrap_or(true);
                if rl_ok {
                    if let Ok(Some(user)) = host.find_user_by_email(&policy.app_id, email).await {
                        if user.status != "disabled" {
                            if let Ok(otp) = host.issue_otp(&policy.app_id, Some(user.id), &user.email, OtpPurpose::PasswordReset, None, policy.otp_ttl_secs).await {
                                let branding = host.app_branding(&policy.app_id);
                                let rendered = render_otp_email(&branding, &user.email, OtpPurpose::PasswordReset, &otp.token, &otp.code, otp.ttl_secs, "/authn");
                                let _ = host.send_email(&policy.app_id, &user.email, &rendered.subject, &rendered.html_body, &rendered.text_body).await;
                            }
                        }
                    }
                }
            }
        }
        return json_resp(202, serde_json::json!({ "status": "ACCEPTED", "message": "If the request is eligible, instructions have been sent." }));
    }

    // 10. `POST /password/reset`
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
            host.redeem_otp_token(&policy.app_id, OtpPurpose::PasswordReset, &tok).await.ok().flatten()
        } else if let (Some(email), Some(code)) = (email_opt, code_opt) {
            host.redeem_otp_code(&policy.app_id, OtpPurpose::PasswordReset, &email, &code, policy.otp_ttl_secs).await.ok().flatten()
        } else {
            None
        };
        let Some(rec) = redeemed else {
            return json_resp(401, serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP", "message": "Password reset token or code is invalid or expired." }));
        };
        let Some(user) = host.find_user_by_email(&policy.app_id, &rec.email).await.ok().flatten() else {
            return json_resp(401, serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP" }));
        };
        let Ok(pw_hash) = host.hash_password(new_password.to_string()).await else {
            return json_resp(500, serde_json::json!({ "error": "HASH_ERROR" }));
        };
        if host.update_password(&user.id, &pw_hash).await.is_err() {
            return json_resp(500, serde_json::json!({ "error": "DATABASE_ERROR" }));
        }
        let _ = host.revoke_all_sessions(&policy.app_id, &user.id).await;
        return json_resp(200, serde_json::json!({ "status": "PASSWORD_RESET", "message": "Password updated and all existing sessions revoked." }));
    }

    // 11. `POST /magic-link/request`
    if method.eq_ignore_ascii_case("POST") && clean_path == "/magic-link/request" {
        if !policy.allow_magic_link_login {
            return json_resp(403, serde_json::json!({ "error": "MAGIC_LINK_DISABLED", "message": "Magic-link sign-in is disabled for this app" }));
        }
        if let Ok(rl) = host.check_rate_limit("ml_ip", &policy.app_id, &client_ip, 20, 900).await {
            if !rl.allowed {
                return json_resp(429, serde_json::json!({ "error": "RATE_LIMITED", "retry_after": rl.retry_after_secs }));
            }
        }
        if let Some(val) = body_json.as_ref() {
            let email = val.get("email").and_then(|s| s.as_str()).unwrap_or("").trim();
            let redirect_uri = val.get("redirect_uri").and_then(|s| s.as_str()).map(|s| s.to_string());
            if policy.validate_email(email).is_ok() {
                let rl_ok = host.check_rate_limit("ml_email", &policy.app_id, email, 5, 900).await.map(|r| r.allowed).unwrap_or(true);
                if rl_ok {
                    let existing = host.find_user_by_email(&policy.app_id, email).await.ok().flatten();
                    let eligible = match (&existing, policy.signup_mode) {
                        (Some(u), _) => u.status != "disabled",
                        (None, SignupMode::Open) => true,
                        (None, _) => false,
                    };
                    if eligible {
                        if let Ok(otp) = host.issue_otp(&policy.app_id, existing.map(|u| u.id), email, OtpPurpose::MagicLogin, redirect_uri, policy.otp_ttl_secs).await {
                            let branding = host.app_branding(&policy.app_id);
                            let rendered = render_otp_email(&branding, email, OtpPurpose::MagicLogin, &otp.token, &otp.code, otp.ttl_secs, "/authn");
                            let _ = host.send_email(&policy.app_id, email, &rendered.subject, &rendered.html_body, &rendered.text_body).await;
                        }
                    }
                }
            }
        }
        return json_resp(202, serde_json::json!({ "status": "ACCEPTED", "message": "If the request is eligible, instructions have been sent." }));
    }

    // 12. `GET / POST /magic-link/verify`
    if (method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("POST")) && clean_path == "/magic-link/verify" {
        let token_opt = extract_query_param(query_str, "token")
            .or_else(|| body_json.as_ref().and_then(|v| v.get("token").and_then(|s| s.as_str()).map(|s| s.to_string())));
        let email_opt = body_json.as_ref().and_then(|v| v.get("email").and_then(|s| s.as_str()).map(|s| s.to_string()));
        let code_opt = body_json.as_ref().and_then(|v| v.get("code").and_then(|s| s.as_str()).map(|s| s.to_string()));

        let redeemed = if let Some(tok) = token_opt {
            host.redeem_otp_token(&policy.app_id, OtpPurpose::MagicLogin, &tok).await.ok().flatten()
        } else if let (Some(email), Some(code)) = (email_opt, code_opt) {
            host.redeem_otp_code(&policy.app_id, OtpPurpose::MagicLogin, &email, &code, policy.otp_ttl_secs).await.ok().flatten()
        } else {
            None
        };
        let Some(rec) = redeemed else {
            return json_resp(401, serde_json::json!({ "error": "INVALID_OR_EXPIRED_OTP", "message": "Magic-link token or code is invalid or expired." }));
        };

        let user = match host.find_user_by_email(&policy.app_id, &rec.email).await.ok().flatten() {
            Some(u) => {
                if u.status == "disabled" {
                    return json_resp(401, serde_json::json!({ "error": "ACCOUNT_DISABLED" }));
                }
                let _ = host.mark_email_verified(&u.id).await;
                u
            }
            None => {
                if policy.signup_mode != SignupMode::Open {
                    return json_resp(401, serde_json::json!({ "error": "SIGNUP_DISABLED" }));
                }
                match host
                    .create_user(CreateUserInput {
                        app_id: policy.app_id.clone(),
                        email: rec.email,
                        password_hash: None,
                        status: "active".to_string(),
                        verified: true,
                        default_roles: policy.default_roles.clone(),
                    })
                    .await
                {
                    Ok(u) => u,
                    Err(e) => return json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
                }
            }
        };

        let (roles, explicit_perms) = host
            .load_user_roles(&policy.app_id, &user.id, &policy.default_roles)
            .await
            .unwrap_or_else(|_| (policy.default_roles.clone(), Vec::new()));
        let permissions = policy.expand_permissions(&roles, explicit_perms);

        return issue_session_response(host, &policy, &headers, &user.id, &user.email, true, user.org_id, roles, permissions).await;
    }

    // 13. WebAuthn / Passkeys (`POST /passkeys/register/{start,finish}`, `POST /passkeys/login/{start,finish}`, `GET /passkeys`, `DELETE /passkeys/:id`)
    if clean_path.starts_with("/passkeys") {
        if !policy.passkeys_enabled {
            return json_resp(
                403,
                serde_json::json!({ "error": "PASSKEYS_DISABLED", "message": "Passkeys are not enabled for this app" }),
            );
        }

        if method.eq_ignore_ascii_case("POST") && clean_path == "/passkeys/register/start" {
            let Some(token) = extract_bearer_token(&headers) else {
                return json_resp(401, serde_json::json!({ "error": "UNAUTHORIZED", "message": "Missing Bearer token" }));
            };
            let claims = match host.verify_jwt(&policy.app_id, &token).await {
                Ok(c) => c,
                Err(e) => return json_resp(401, serde_json::json!({ "error": "INVALID_TOKEN", "message": e.message })),
            };
            return match host.passkey_register_start(&policy.app_id, &claims.sub, &claims.email).await {
                Ok(opts) => json_resp(200, opts),
                Err(e) => json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
            };
        }

        if method.eq_ignore_ascii_case("POST") && clean_path == "/passkeys/register/finish" {
            let Some(token) = extract_bearer_token(&headers) else {
                return json_resp(401, serde_json::json!({ "error": "UNAUTHORIZED", "message": "Missing Bearer token" }));
            };
            let claims = match host.verify_jwt(&policy.app_id, &token).await {
                Ok(c) => c,
                Err(e) => return json_resp(401, serde_json::json!({ "error": "INVALID_TOKEN", "message": e.message })),
            };
            let Some(val) = body_json.as_ref() else {
                return json_resp(400, serde_json::json!({ "error": "INVALID_BODY" }));
            };
            return match host.passkey_register_finish(&policy.app_id, &claims.sub, val).await {
                Ok(res) => json_resp(200, res),
                Err(e) => json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
            };
        }

        if method.eq_ignore_ascii_case("POST") && clean_path == "/passkeys/login/start" {
            let email = body_json
                .as_ref()
                .and_then(|v| v.get("email").and_then(|s| s.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            return match host.passkey_login_start(&policy.app_id, email).await {
                Ok(opts) => json_resp(200, opts),
                Err(e) => json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
            };
        }

        if method.eq_ignore_ascii_case("POST") && clean_path == "/passkeys/login/finish" {
            let Some(val) = body_json.as_ref() else {
                return json_resp(400, serde_json::json!({ "error": "INVALID_BODY" }));
            };
            let user = match host.passkey_login_finish(&policy.app_id, val).await {
                Ok(u) => u,
                Err(e) => return json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
            };
            if user.status != "active" || user.is_locked {
                return json_resp(401, serde_json::json!({ "error": "INVALID_CREDENTIALS", "message": "Account is disabled or locked." }));
            }
            let (roles, explicit_perms) = host
                .load_user_roles(&policy.app_id, &user.id, &policy.default_roles)
                .await
                .unwrap_or_else(|_| (policy.default_roles.clone(), Vec::new()));
            let permissions = policy.expand_permissions(&roles, explicit_perms);
            return issue_session_response(
                host,
                &policy,
                &headers,
                &user.id,
                &user.email,
                user.email_verified,
                user.org_id,
                roles,
                permissions,
            )
            .await;
        }

        if method.eq_ignore_ascii_case("GET") && clean_path == "/passkeys" {
            let Some(token) = extract_bearer_token(&headers) else {
                return json_resp(401, serde_json::json!({ "error": "UNAUTHORIZED", "message": "Missing Bearer token" }));
            };
            let claims = match host.verify_jwt(&policy.app_id, &token).await {
                Ok(c) => c,
                Err(e) => return json_resp(401, serde_json::json!({ "error": "INVALID_TOKEN", "message": e.message })),
            };
            return match host.passkey_list(&policy.app_id, &claims.sub).await {
                Ok(list) => json_resp(200, list),
                Err(e) => json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
            };
        }

        if method.eq_ignore_ascii_case("DELETE") && clean_path.starts_with("/passkeys/") {
            let Some(token) = extract_bearer_token(&headers) else {
                return json_resp(401, serde_json::json!({ "error": "UNAUTHORIZED", "message": "Missing Bearer token" }));
            };
            let claims = match host.verify_jwt(&policy.app_id, &token).await {
                Ok(c) => c,
                Err(e) => return json_resp(401, serde_json::json!({ "error": "INVALID_TOKEN", "message": e.message })),
            };
            let passkey_id = clean_path.trim_start_matches("/passkeys/").trim_matches('/');
            return match host.passkey_delete(&policy.app_id, &claims.sub, passkey_id).await {
                Ok(true) => json_resp(200, serde_json::json!({ "status": "DELETED", "id": passkey_id })),
                Ok(false) => json_resp(404, serde_json::json!({ "error": "NOT_FOUND" })),
                Err(e) => json_resp(e.status, serde_json::json!({ "error": e.code, "message": e.message })),
            };
        }
    }

    json_resp(404, serde_json::json!({ "error": "NOT_FOUND", "message": format!("Unknown AuthN route: {} {}", method, clean_path) }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{AuthHostError, AuthUserRecord, CreatedSession, IssuedOtp, OtpRecord, RateLimitDecision};
    use crate::templates::EmailBranding;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MockAuthHost {
        policy: AuthPolicySnapshot,
        users: Mutex<HashMap<(String, String), AuthUserRecord>>,
        otps: Mutex<HashMap<String, OtpRecord>>,
        sent_emails: Mutex<Vec<(String, String)>>,
    }

    impl MockAuthHost {
        fn new(signup_mode: SignupMode) -> Self {
            Self {
                policy: AuthPolicySnapshot {
                    app_id: "demo".to_string(),
                    signup_mode,
                    require_email_verification: true,
                    allow_password_login: true,
                    allow_magic_link_login: true,
                    otp_ttl_secs: 900,
                    access_ttl_secs: 900,
                    refresh_ttl_secs: 3600,
                    allowed_domains: vec![],
                    blocked_domains: vec![],
                    password_min_length: 12,
                    password_max_length: 128,
                    default_roles: vec!["member".to_string()],
                    allowed_roles: vec!["member".to_string(), "editor".to_string()],
                    role_permissions: HashMap::from([(
                        "member".to_string(),
                        vec!["docs:read".to_string()],
                    )]),
                    delivery_mode: TokenDeliveryMode::Dual,
                    cookie_name: "spectra_refresh".to_string(),
                    cookie_same_site: "Lax".to_string(),
                    cookie_secure: true,
                    cookie_domain: None,
                    max_failed_logins: 5,
                    lockout_duration_secs: 900,
                    issuer: Some("https://auth.example.com".to_string()),
                    audience: Some("spectra".to_string()),
                    passkeys_enabled: true,
                    passkeys_rp_id: Some("example.com".to_string()),
                    passkeys_rp_name: Some("Demo App".to_string()),
                    passkeys_user_verification: "preferred".to_string(),
                },
                users: Mutex::new(HashMap::new()),
                otps: Mutex::new(HashMap::new()),
                sent_emails: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl AuthHost for MockAuthHost {
        fn is_known_app(&self, _app_id: &str) -> bool { true }
        fn resolve_policy(&self, _app_id: Option<&str>) -> AuthPolicySnapshot { self.policy.clone() }
        fn default_base_url(&self) -> String { "http://localhost:8081".to_string() }
        fn app_branding(&self, _app_id: &str) -> EmailBranding { EmailBranding::default() }
        fn now_unix_secs(&self) -> u64 { 1_764_550_000 }
        async fn hash_password(&self, password: String) -> Result<String, AuthHostError> { Ok(format!("mockhash:{}", password)) }
        async fn verify_password_ct(&self, password: String, stored_hash: Option<String>) -> Result<bool, AuthHostError> {
            Ok(stored_hash.as_deref() == Some(&format!("mockhash:{}", password)))
        }
        async fn mint_jwt(&self, _app_id: &str, claims: &AccessTokenClaims) -> Result<String, AuthHostError> {
            Ok(format!("mock.jwt.{}", claims.sub))
        }
        async fn verify_jwt(&self, _app_id: &str, _token: &str) -> Result<AccessTokenClaims, AuthHostError> {
            Err(AuthHostError::new(401, "INVALID_TOKEN", "mock"))
        }
        async fn get_jwks(&self, _app_id: &str) -> serde_json::Value { serde_json::json!({ "keys": [] }) }
        async fn check_rate_limit(&self, _: &str, _: &str, _: &str, _: u64, _: u64) -> Result<RateLimitDecision, AuthHostError> {
            Ok(RateLimitDecision { allowed: true, retry_after_secs: 0 })
        }
        async fn issue_otp(&self, app_id: &str, user_id: Option<String>, email: &str, purpose: OtpPurpose, _: Option<String>, ttl: u64) -> Result<IssuedOtp, AuthHostError> {
            let tok = format!("tok_{}", purpose.as_str());
            self.otps.lock().unwrap().insert(tok.clone(), OtpRecord { app_id: app_id.to_string(), user_id, email: email.to_string(), purpose });
            Ok(IssuedOtp { token: tok, code: "123456".to_string(), ttl_secs: ttl })
        }
        async fn redeem_otp_token(&self, app_id: &str, purpose: OtpPurpose, token: &str) -> Result<Option<OtpRecord>, AuthHostError> {
            let rec = self.otps.lock().unwrap().remove(token);
            Ok(rec.filter(|r| r.app_id == app_id && r.purpose == purpose))
        }
        async fn redeem_otp_code(&self, _: &str, _: OtpPurpose, _: &str, _: &str, _: u64) -> Result<Option<OtpRecord>, AuthHostError> { Ok(None) }
        async fn create_session(&self, _: &str, _: &str, _: u64, _: Option<String>, _: Option<String>) -> Result<CreatedSession, AuthHostError> {
            Ok(CreatedSession { session_id: "sess-1".to_string(), family_id: "fam-1".to_string(), refresh_token: "rt-1".to_string() })
        }
        async fn rotate_refresh(&self, _: &str, _: &str, _: u64) -> Result<RefreshOutcome, AuthHostError> { Ok(RefreshOutcome::Invalid) }
        async fn revoke_refresh(&self, _: &str, _: &str) -> Result<(), AuthHostError> { Ok(()) }
        async fn revoke_all_sessions(&self, _: &str, _: &str) -> Result<usize, AuthHostError> { Ok(1) }
        async fn find_user_by_email(&self, app_id: &str, email: &str) -> Result<Option<AuthUserRecord>, AuthHostError> {
            Ok(self.users.lock().unwrap().get(&(app_id.to_string(), email.to_ascii_lowercase())).cloned())
        }
        async fn find_user_by_id(&self, _: &str, _: &str) -> Result<Option<AuthUserRecord>, AuthHostError> { Ok(None) }
        async fn create_user(&self, input: CreateUserInput) -> Result<AuthUserRecord, AuthHostError> {
            let rec = AuthUserRecord {
                id: Uuid::now_v7().to_string(),
                app_id: input.app_id.clone(),
                email: input.email.clone(),
                password_hash: input.password_hash,
                email_verified: input.verified,
                status: input.status,
                is_locked: false,
                org_id: None,
            };
            self.users.lock().unwrap().insert((input.app_id, input.email.to_ascii_lowercase()), rec.clone());
            Ok(rec)
        }
        async fn load_user_roles(&self, _: &str, _: &str, default_roles: &[String]) -> Result<(Vec<String>, Vec<String>), AuthHostError> {
            Ok((default_roles.to_vec(), vec![]))
        }
        async fn record_failed_login(&self, _: &str, _: u32, _: u64) -> Result<(), AuthHostError> { Ok(()) }
        async fn reset_failed_logins(&self, _: &str) -> Result<(), AuthHostError> { Ok(()) }
        async fn mark_email_verified(&self, user_id: &str) -> Result<(), AuthHostError> {
            for u in self.users.lock().unwrap().values_mut() {
                if u.id == user_id { u.email_verified = true; }
            }
            Ok(())
        }
        async fn update_password(&self, _: &str, _: &str) -> Result<(), AuthHostError> { Ok(()) }
        async fn send_email(&self, _: &str, to: &str, subject: &str, _: &str, _: &str) -> Result<(), AuthHostError> {
            self.sent_emails.lock().unwrap().push((to.to_string(), subject.to_string()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_register_verify_and_dual_cookie_login_flow() {
        let host = MockAuthHost::new(SignupMode::Open);

        // 1. Register returns 202 and sends verification email
        let (status, _, _) = handle_http(
            &host,
            "POST",
            "/register",
            vec![],
            serde_json::to_vec(&serde_json::json!({
                "email": "alice@example.com",
                "password": "CorrectHorseBatteryStaple!"
            })).unwrap(),
        ).await;
        assert_eq!(status, 202);
        assert_eq!(host.sent_emails.lock().unwrap().len(), 1);

        // 2. Login BEFORE email verification must fail with uniform 401 INVALID_CREDENTIALS
        let (status, _, _) = handle_http(
            &host,
            "POST",
            "/login",
            vec![],
            serde_json::to_vec(&serde_json::json!({
                "email": "alice@example.com",
                "password": "CorrectHorseBatteryStaple!"
            })).unwrap(),
        ).await;
        assert_eq!(status, 401);

        // 3. Verify email via OTP token
        let (status, _, _) = handle_http(&host, "GET", "/verify-email?token=tok_verify_email", vec![], vec![]).await;
        assert_eq!(status, 200);

        // 4. Login AFTER verification with X-Auth-Mode: cookie sets HttpOnly refresh cookie + returns JWT
        let (status, headers, body) = handle_http(
            &host,
            "POST",
            "/login",
            vec![("X-Auth-Mode".to_string(), "cookie".to_string())],
            serde_json::to_vec(&serde_json::json!({
                "email": "alice@example.com",
                "password": "CorrectHorseBatteryStaple!"
            })).unwrap(),
        ).await;
        assert_eq!(status, 200);
        assert!(headers.iter().any(|(k, v)| k == "set-cookie" && v.contains("HttpOnly") && v.contains("spectra_refresh=rt-1")));
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["access_token"].as_str().unwrap().starts_with("mock.jwt."));
        assert_eq!(json["user"]["roles"], serde_json::json!(["member"]));
        assert_eq!(json["user"]["permissions"], serde_json::json!(["docs:read"]));

        // 5. Public GET /policy exposes password_min_length and enabled methods
        let (p_status, _, p_body) = handle_http(&host, "GET", "/policy", vec![], vec![]).await;
        assert_eq!(p_status, 200);
        let p_json: serde_json::Value = serde_json::from_slice(&p_body).unwrap();
        assert_eq!(p_json["password_min_length"], 12);
        assert_eq!(p_json["methods"]["passkeys"], true);
    }

    #[tokio::test]
    async fn test_invite_only_blocks_public_register() {
        let host = MockAuthHost::new(SignupMode::InviteOnly);
        let (status, _, _) = handle_http(
            &host,
            "POST",
            "/register",
            vec![],
            serde_json::to_vec(&serde_json::json!({
                "email": "bob@example.com",
                "password": "CorrectHorseBatteryStaple!"
            })).unwrap(),
        ).await;
        assert_eq!(status, 403);
    }

    #[test]
    fn test_v3_extract_client_ip_ignores_spoofed_xff_by_default() {
        // Without FLUX_TRUST_PROXY_HEADERS=true, spoofed X-Forwarded-For / CF-Connecting-IP must be ignored
        let headers = vec![
            ("cf-connecting-ip".to_string(), "198.51.100.77".to_string()),
            ("x-forwarded-for".to_string(), "203.0.113.88, 10.0.0.1".to_string()),
            ("x-spectra-peer-ip".to_string(), "10.0.0.42".to_string()),
        ];
        assert_eq!(extract_client_ip(&headers), "10.0.0.42");
    }

    #[tokio::test]
    async fn test_v8_cookie_refresh_blocks_cross_site_csrf_flux_sec_0006() {
        let host = MockAuthHost::new(SignupMode::Open);
        let (status, _, body) = handle_http(
            &host,
            "POST",
            "/refresh",
            vec![
                ("cookie".to_string(), "spectra_refresh=rt-1".to_string()),
                ("sec-fetch-site".to_string(), "cross-site".to_string()),
            ],
            vec![],
        )
        .await;
        assert_eq!(status, 403);
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "CSRF_ORIGIN_DENIED");
        assert_eq!(json["error_code"], "FLUX-SEC-0006");
    }
}
