use super::WasmHost;
use anyhow::{anyhow, Result};

impl WasmHost {
    /// Dispatches HTTP requests to native built-in fluxcells when no guest WASM module is loaded.
    pub async fn dispatch_builtin(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), anyhow::Error> {
        let clean_path = relative_path.split('?').next().unwrap_or(relative_path);
        let query_str = relative_path.split_once('?').map(|(_, q)| q).unwrap_or("");

        match fluxcell_name {
            "authn" => {
                let resp = crate::http::handlers::authn::handle_authn_http(
                    method,
                    relative_path,
                    headers,
                    body,
                    self.internal_storage.as_ref(),
                    self.db_registry.as_ref(),
                    self.dynamic_state.as_ref(),
                    &self.key_manager,
                )
                .await;
                return Ok(resp);
            }
            "magic_link" | "magic-link" => {
                if clean_path == "/verify" || clean_path == "/auth/verify" {
                    let mut token_opt = None;
                    for param in query_str.split('&') {
                        if let Some((k, v)) = param.split_once('=') {
                            if k == "token" || k == "code" {
                                token_opt = Some(v.to_string());
                                break;
                            }
                        }
                    }
                    if token_opt.is_none() && !body.is_empty() {
                        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) {
                            token_opt = val.get("token")
                                .or_else(|| val.get("code"))
                                .and_then(|t| t.as_str())
                                .map(|s| s.to_string());
                        }
                    }

                    if let Some(token) = token_opt {
                        let clean_token = token.trim().replace(['-', ' '], "");
                        if let Some(storage) = &self.internal_storage {
                            let key = format!("magic_token:{}", clean_token);
                            if let Ok(Some(stored_raw)) = storage.get_del(&key).await {
                                // Backward-compatible parse: JSON {"email":..., "app_id":..., "tenant":...} or legacy plain email string
                                let (email, app_opt) = if let Ok(v) = serde_json::from_str::<serde_json::Value>(&stored_raw) {
                                    let em = v.get("email")
                                        .and_then(|e| e.as_str())
                                        .unwrap_or(&stored_raw)
                                        .to_string();
                                    let app = v.get("app_id")
                                        .or_else(|| v.get("app"))
                                        .or_else(|| v.get("tenant"))
                                        .and_then(|t| t.as_str())
                                        .map(|s| s.to_string());
                                    (em, app)
                                } else {
                                    (stored_raw, None)
                                };

                                let auth_policy = if let Some(ref ds) = self.dynamic_state {
                                    ds.load().config.auth.resolve_for_app(app_opt.as_deref())
                                } else {
                                    crate::config::AuthConfig::default().resolve_for_app(app_opt.as_deref())
                                };
                                let session_ttl = auth_policy.session_ttl_secs;

                                // Resolve canonical user_id + roles from PostgreSQL `auth_users` / `auth_user_roles` when available
                                #[cfg(feature = "postgres")]
                                let pg_pool = self.db_registry.as_ref().and_then(|r| r.default_pg_pool());

                                let mut resolved_sub = email.clone();
                                let mut resolved_roles = auth_policy.default_roles.clone();
                                let mut resolved_perms: Vec<String> = Vec::new();
                                let mut resolved_org: Option<String> = None;

                                #[cfg(feature = "postgres")]
                                if let Some(ref pool) = pg_pool {
                                    if let Ok(Some(user)) = crate::auth_core::repo::find_user_by_email(pool, &auth_policy.app_id, &email).await {
                                        resolved_sub = user.id.to_string();
                                        resolved_org = user.org_id();
                                        if let Ok(rp) = crate::auth_core::repo::load_user_roles(pool, &auth_policy.app_id, &resolved_sub, &auth_policy.default_roles).await {
                                            resolved_roles = rp.roles;
                                            resolved_perms = rp.permissions;
                                        }
                                    }
                                }

                                let session_id = uuid::Uuid::now_v7().to_string();
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let claims = crate::auth_core::jwt::AccessTokenClaims {
                                    iss: auth_policy.signing.issuer.clone(),
                                    sub: resolved_sub.clone(),
                                    aud: auth_policy.signing.audience.clone(),
                                    iat: now,
                                    nbf: now,
                                    exp: now.saturating_add(session_ttl),
                                    jti: uuid::Uuid::now_v7().to_string(),
                                    sid: session_id.clone(),
                                    email: email.clone(),
                                    email_verified: true,
                                    app_id: app_opt.clone(),
                                    org_id: resolved_org,
                                    roles: resolved_roles.clone(),
                                    permissions: resolved_perms.clone(),
                                };
                                let token_jwt = match self
                                    .key_manager
                                    .mint_jwt(
                                        &auth_policy.app_id,
                                        &claims,
                                        &auth_policy.signing,
                                        #[cfg(feature = "postgres")]
                                        pg_pool.as_ref(),
                                    )
                                    .await
                                {
                                    Ok(jwt) => jwt,
                                    Err(e) => {
                                        log::error!("Failed to mint JWT during magic-link verification: {:#}", e);
                                        let err_bytes = serde_json::json!({
                                            "status": "ERROR",
                                            "error": "TOKEN_SIGNING_FAILED",
                                            "message": "Failed to sign authentication token"
                                        })
                                        .to_string()
                                        .into_bytes();
                                        let headers = vec![("content-type".to_string(), "application/json".to_string())];
                                        return Ok((500, headers, err_bytes));
                                    }
                                };

                                let roles_json = serde_json::to_string(&resolved_roles).unwrap_or_else(|_| "[]".to_string());
                                // Preload Kevy storage cache for L2 lookups
                                let _ = storage.set(&format!("auth:session:{}:roles", session_id), &roles_json, session_ttl).await;
                                let _ = storage.set(&format!("auth:user:{}:roles", resolved_sub), &roles_json, session_ttl).await;

                                let resp = serde_json::json!({
                                    "status": "VERIFIED",
                                    "sub": resolved_sub,
                                    "email": email,
                                    "app_id": app_opt,
                                    "tenant": app_opt,
                                    "session_id": session_id,
                                    "roles": resolved_roles,
                                    "permissions": resolved_perms,
                                    "expires_in": session_ttl,
                                    "token": token_jwt,
                                });
                                let resp_bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
                                let headers = vec![("content-type".to_string(), "application/json".to_string())];
                                return Ok((200, headers, resp_bytes));
                            }
                        }
                    }

                    let err_resp = serde_json::json!({
                        "error": "INVALID_OR_EXPIRED_TOKEN",
                        "message": "The magic link token is invalid, expired, or has already been redeemed."
                    });
                    let resp_bytes = serde_json::to_vec(&err_resp).unwrap_or_else(|_| b"{}".to_vec());
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((401, headers, resp_bytes));
                } else if clean_path == "/.well-known/jwks.json" || clean_path == "/auth/.well-known/jwks.json" {
                    let auth_policy = if let Some(ref ds) = self.dynamic_state {
                        ds.load().config.auth.resolve_for_app(None)
                    } else {
                        crate::config::AuthConfig::default().resolve_for_app(None)
                    };
                    #[cfg(feature = "postgres")]
                    let pg_pool = self.db_registry.as_ref().and_then(|r| r.default_pg_pool());
                    let jwks = self
                        .key_manager
                        .get_jwks_json(
                            "",
                            &auth_policy.signing,
                            #[cfg(feature = "postgres")]
                            pg_pool.as_ref(),
                        )
                        .await;
                    let resp_bytes = serde_json::to_vec(&jwks).unwrap_or_else(|_| b"{\"keys\":[]}".to_vec());
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                } else if clean_path == "/.well-known/openid-configuration" || clean_path == "/auth/.well-known/openid-configuration" {
                    let base_url = std::env::var("FLUX__BASE_URL").unwrap_or_else(|_| "http://127.0.0.1:8081".to_string());
                    let oidc_cfg = fluxcell_magic_link::get_openid_configuration(&base_url);
                    let resp_bytes = serde_json::to_vec(&oidc_cfg).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                } else if clean_path == "/status" {
                    let routes_json: Vec<serde_json::Value> = fluxcell_magic_link::get_routes()
                        .into_iter()
                        .map(|r| serde_json::json!({
                            "method": r.method,
                            "path": r.path,
                            "description": r.description,
                        }))
                        .collect();
                    let status = serde_json::json!({
                        "status": "ok",
                        "fluxcell": "magic_link",
                        "routes": routes_json,
                        "subscriptions": fluxcell_magic_link::get_subscriptions(),
                    });
                    let resp_bytes = serde_json::to_vec(&status).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                }
            }
            "webhook" => {
                if clean_path == "/health" {
                    let status = serde_json::json!({ "status": "ok", "fluxcell": "webhook" });
                    let resp_bytes = serde_json::to_vec(&status).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                } else if clean_path == "/dlq" {
                    let dlq_entries: Vec<serde_json::Value> = Vec::new();
                    let resp_bytes = serde_json::to_vec(&dlq_entries).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                } else if clean_path == "/test" {
                    let resp = serde_json::json!({ "status": "delivered" });
                    let resp_bytes = serde_json::to_vec(&resp).unwrap();
                    let headers = vec![("content-type".to_string(), "application/json".to_string())];
                    return Ok((200, headers, resp_bytes));
                }
            }
            _ => {}
        }

        Err(anyhow!("Fluxcell '{}' not registered", fluxcell_name))
    }
}

#[async_trait::async_trait]
impl crate::http::FluxcellHttpDispatcher for WasmHost {
    async fn dispatch(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), anyhow::Error> {
        let (status, resp_headers, resp_body, _) = self
            .dispatch_with_spans(fluxcell_name, relative_path, method, headers, body)
            .await?;
        Ok((status, resp_headers, resp_body))
    }

    async fn dispatch_with_spans(
        &self,
        fluxcell_name: &str,
        relative_path: &str,
        method: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>, Vec<crate::telemetry::HostCallSpan>), anyhow::Error> {
        let is_registered = self.is_fluxcell_registered(fluxcell_name);
        if !is_registered {
            let res = self.dispatch_builtin(fluxcell_name, relative_path, method, headers, body).await?;
            return Ok((res.0, res.1, res.2, Vec::new()));
        }

        let offload = self.get_fluxcell_offload_strategy(fluxcell_name).unwrap_or(crate::config::OffloadStrategy::BlockingPool);

        let (res, spans) = match offload {
            crate::config::OffloadStrategy::BlockingPool | crate::config::OffloadStrategy::DedicatedWorker => {
                let host = self.clone();
                let name = fluxcell_name.to_string();
                let rel = relative_path.to_string();
                let m = method.to_string();
                let h = headers.clone();
                let b = body.clone();
                tokio::task::spawn_blocking(move || {
                    host.invoke_http_with_spans(&name, &rel, &m, h, b)
                })
                .await
                .map_err(|e| anyhow!("Execution worker thread join error: {}", e))?
            }
            crate::config::OffloadStrategy::Inline => {
                self.invoke_http_with_spans(fluxcell_name, relative_path, method, headers.clone(), body.clone())
            }
        };

        match res {
            Ok(r) => Ok((r.0, r.1, r.2, spans)),
            Err(e) => {
                match self.dispatch_builtin(fluxcell_name, relative_path, method, headers, body).await {
                    Ok(builtin_res) => Ok((builtin_res.0, builtin_res.1, builtin_res.2, spans)),
                    Err(_) => Err(e),
                }
            }
        }
    }
}
