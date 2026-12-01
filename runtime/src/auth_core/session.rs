//! Stateful Refresh Token Rotation, Reuse-Detection Family Revocation & Dual-Mode Cookies
//!
//! All session & refresh token state lives exclusively in `internal-storage`.
//! Refresh tokens are stored strictly as SHA-256 hashes.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth_core::{generate_opaque_token, sha256_hex};
use crate::config::{ResolvedAuthPolicy, TokenDeliveryMode};
use crate::storage::FluxStorage;

const MAX_USER_SESSIONS_TRACKED: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshTokenRecord {
    pub family_id: String,
    pub session_id: String,
    pub user_id: String,
    pub app_id: String,
    pub used: bool,
    pub replaced_by_hash: Option<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionFamilyRecord {
    pub family_id: String,
    pub session_id: String,
    pub user_id: String,
    pub app_id: String,
    pub active_refresh_hash: String,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: String,
    pub family_id: String,
    pub user_id: String,
    pub app_id: String,
    pub created_at: String,
    pub last_seen_at: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreatedSession {
    pub session_id: String,
    pub family_id: String,
    pub refresh_token: String,
}

#[derive(Debug, Clone)]
pub enum RefreshOutcome {
    Rotated {
        session_id: String,
        family_id: String,
        user_id: String,
        app_id: String,
        new_refresh_token: String,
    },
    Invalid,
    ReusedCompromised {
        family_id: String,
        user_id: String,
    },
}

fn refresh_key(hash: &str) -> String {
    format!("authn:refresh:{}", hash)
}

fn family_key(family_id: &str) -> String {
    format!("authn:family:{}", family_id)
}

fn session_key(session_id: &str) -> String {
    format!("authn:session:{}", session_id)
}

fn user_sessions_key(app_id: &str, user_id: &str) -> String {
    format!("authn:user_sessions:{}:{}", app_id, user_id)
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Creates a brand new session + refresh token family in `internal-storage`.
pub async fn create_session(
    storage: &dyn FluxStorage,
    app_id: &str,
    user_id: &str,
    refresh_ttl_secs: u64,
    ip: Option<String>,
    user_agent: Option<String>,
) -> Result<CreatedSession> {
    let ttl = refresh_ttl_secs.max(60);
    let session_id = Uuid::now_v7().to_string();
    let family_id = Uuid::now_v7().to_string();
    let refresh_token = generate_opaque_token();
    let refresh_hash = sha256_hex(&refresh_token);
    let now_iso = chrono::Utc::now().to_rfc3339();

    let refresh_rec = RefreshTokenRecord {
        family_id: family_id.clone(),
        session_id: session_id.clone(),
        user_id: user_id.to_string(),
        app_id: app_id.to_string(),
        used: false,
        replaced_by_hash: None,
        expires_at: now_unix_secs().saturating_add(ttl),
    };

    let family_rec = SessionFamilyRecord {
        family_id: family_id.clone(),
        session_id: session_id.clone(),
        user_id: user_id.to_string(),
        app_id: app_id.to_string(),
        active_refresh_hash: refresh_hash.clone(),
        revoked: false,
    };

    let session_rec = SessionRecord {
        session_id: session_id.clone(),
        family_id: family_id.clone(),
        user_id: user_id.to_string(),
        app_id: app_id.to_string(),
        created_at: now_iso.clone(),
        last_seen_at: now_iso,
        ip,
        user_agent,
    };

    storage
        .set(&refresh_key(&refresh_hash), &serde_json::to_string(&refresh_rec)?, ttl)
        .await?;
    storage
        .set(&family_key(&family_id), &serde_json::to_string(&family_rec)?, ttl)
        .await?;
    storage
        .set(&session_key(&session_id), &serde_json::to_string(&session_rec)?, ttl)
        .await?;

    // Track in user's session list for logout-all / password-reset revocation
    let idx_key = user_sessions_key(app_id, user_id);
    let mut sessions: Vec<String> = storage
        .get(&idx_key)
        .await?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    sessions.push(session_id.clone());
    if sessions.len() > MAX_USER_SESSIONS_TRACKED {
        let excess = sessions.len() - MAX_USER_SESSIONS_TRACKED;
        sessions.drain(0..excess);
    }
    storage
        .set(&idx_key, &serde_json::to_string(&sessions)?, ttl)
        .await?;

    Ok(CreatedSession {
        session_id,
        family_id,
        refresh_token,
    })
}

/// Rotates a refresh token. If an already-used refresh token is presented again,
/// revokes the entire token family immediately (replay / theft detection).
pub async fn rotate_refresh_token(
    storage: &dyn FluxStorage,
    app_id: &str,
    refresh_token: &str,
    refresh_ttl_secs: u64,
) -> Result<RefreshOutcome> {
    let clean = refresh_token.trim();
    if clean.is_empty() {
        return Ok(RefreshOutcome::Invalid);
    }

    let hash = sha256_hex(clean);
    let r_key = refresh_key(&hash);
    let Some(raw) = storage.get(&r_key).await? else {
        return Ok(RefreshOutcome::Invalid);
    };
    let mut rec: RefreshTokenRecord = serde_json::from_str(&raw)
        .map_err(|e| anyhow!("Corrupt refresh token record: {}", e))?;

    if rec.app_id != app_id {
        return Ok(RefreshOutcome::Invalid);
    }

    let f_key = family_key(&rec.family_id);
    let family_opt: Option<SessionFamilyRecord> = storage
        .get(&f_key)
        .await?
        .and_then(|s| serde_json::from_str(&s).ok());

    let Some(mut family) = family_opt else {
        return Ok(RefreshOutcome::Invalid);
    };

    if family.revoked {
        return Ok(RefreshOutcome::Invalid);
    }

    if rec.used {
        // Replay attack detected! Revoke the entire session family immediately.
        revoke_family(storage, &mut family).await?;
        return Ok(RefreshOutcome::ReusedCompromised {
            family_id: rec.family_id,
            user_id: rec.user_id,
        });
    }

    if now_unix_secs() > rec.expires_at {
        return Ok(RefreshOutcome::Invalid);
    }

    // Mint successor refresh token
    let ttl = refresh_ttl_secs.max(60);
    let new_token = generate_opaque_token();
    let new_hash = sha256_hex(&new_token);

    rec.used = true;
    rec.replaced_by_hash = Some(new_hash.clone());
    // Keep old token marked `used = true` so replay can be detected during remaining window
    let remaining_ttl = rec.expires_at.saturating_sub(now_unix_secs()).max(60);
    storage
        .set(&r_key, &serde_json::to_string(&rec)?, remaining_ttl)
        .await?;

    let new_rec = RefreshTokenRecord {
        family_id: rec.family_id.clone(),
        session_id: rec.session_id.clone(),
        user_id: rec.user_id.clone(),
        app_id: rec.app_id.clone(),
        used: false,
        replaced_by_hash: None,
        expires_at: now_unix_secs().saturating_add(ttl),
    };
    storage
        .set(&refresh_key(&new_hash), &serde_json::to_string(&new_rec)?, ttl)
        .await?;

    family.active_refresh_hash = new_hash;
    storage
        .set(&f_key, &serde_json::to_string(&family)?, ttl)
        .await?;

    // Touch session last_seen_at
    let s_key = session_key(&rec.session_id);
    if let Ok(Some(s_raw)) = storage.get(&s_key).await {
        if let Ok(mut s_rec) = serde_json::from_str::<SessionRecord>(&s_raw) {
            s_rec.last_seen_at = chrono::Utc::now().to_rfc3339();
            let _ = storage.set(&s_key, &serde_json::to_string(&s_rec)?, ttl).await;
        }
    }

    Ok(RefreshOutcome::Rotated {
        session_id: rec.session_id,
        family_id: rec.family_id,
        user_id: rec.user_id,
        app_id: rec.app_id,
        new_refresh_token: new_token,
    })
}

async fn revoke_family(storage: &dyn FluxStorage, family: &mut SessionFamilyRecord) -> Result<()> {
    family.revoked = true;
    let _ = storage
        .set(&family_key(&family.family_id), &serde_json::to_string(family)?, 3600)
        .await;
    let _ = storage.delete(&refresh_key(&family.active_refresh_hash)).await;
    let _ = storage.delete(&session_key(&family.session_id)).await;
    Ok(())
}

/// Revokes a single session by its refresh token (used by `/authn/logout`).
pub async fn revoke_by_refresh_token(
    storage: &dyn FluxStorage,
    app_id: &str,
    refresh_token: &str,
) -> Result<bool> {
    let hash = sha256_hex(refresh_token.trim());
    let Some(raw) = storage.get(&refresh_key(&hash)).await? else {
        return Ok(false);
    };
    let rec: RefreshTokenRecord = serde_json::from_str(&raw)?;
    if rec.app_id != app_id {
        return Ok(false);
    }
    if let Some(f_raw) = storage.get(&family_key(&rec.family_id)).await? {
        if let Ok(mut family) = serde_json::from_str::<SessionFamilyRecord>(&f_raw) {
            revoke_family(storage, &mut family).await?;
        }
    }
    let _ = storage.delete(&refresh_key(&hash)).await;
    Ok(true)
}

/// Revokes ALL active sessions for a user in an app (used by `/authn/logout-all`, password reset, admin disable).
pub async fn revoke_all_user_sessions(
    storage: &dyn FluxStorage,
    app_id: &str,
    user_id: &str,
) -> Result<usize> {
    let idx_key = user_sessions_key(app_id, user_id);
    let Some(raw) = storage.get_del(&idx_key).await? else {
        return Ok(0);
    };
    let session_ids: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
    let mut revoked_count = 0;

    for sid in session_ids {
        if let Ok(Some(s_raw)) = storage.get_del(&session_key(&sid)).await {
            if let Ok(s_rec) = serde_json::from_str::<SessionRecord>(&s_raw) {
                if let Ok(Some(f_raw)) = storage.get(&family_key(&s_rec.family_id)).await {
                    if let Ok(mut family) = serde_json::from_str::<SessionFamilyRecord>(&f_raw) {
                        let _ = revoke_family(storage, &mut family).await;
                    }
                }
                revoked_count += 1;
            }
        }
    }

    Ok(revoked_count)
}

/// Determines whether a response should set an `HttpOnly` refresh cookie based on policy and request header.
pub fn should_set_refresh_cookie(
    policy: &ResolvedAuthPolicy,
    headers: &[(String, String)],
) -> bool {
    match policy.delivery_mode {
        TokenDeliveryMode::Cookie => true,
        TokenDeliveryMode::Dual => headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-auth-mode") && v.trim().eq_ignore_ascii_case("cookie")),
        TokenDeliveryMode::Json => false,
    }
}

/// Builds the `Set-Cookie` header value for the refresh token.
pub fn build_refresh_set_cookie(
    policy: &ResolvedAuthPolicy,
    refresh_token: &str,
    mount_path: &str,
) -> String {
    let path = if mount_path.is_empty() { "/authn" } else { mount_path };
    let mut cookie = format!(
        "{}={}; HttpOnly; Path={}; Max-Age={}; SameSite={}",
        policy.cookie_name, refresh_token, path, policy.refresh_ttl_secs, policy.cookie_same_site
    );
    if policy.cookie_secure {
        cookie.push_str("; Secure");
    }
    if let Some(ref domain) = policy.cookie_domain {
        if !domain.trim().is_empty() {
            cookie.push_str(&format!("; Domain={}", domain.trim()));
        }
    }
    cookie
}

/// Builds a `Set-Cookie` header that clears the refresh token cookie on logout.
pub fn build_clear_refresh_cookie(policy: &ResolvedAuthPolicy, mount_path: &str) -> String {
    let path = if mount_path.is_empty() { "/authn" } else { mount_path };
    let mut cookie = format!(
        "{}=; HttpOnly; Path={}; Max-Age=0; SameSite={}",
        policy.cookie_name, path, policy.cookie_same_site
    );
    if policy.cookie_secure {
        cookie.push_str("; Secure");
    }
    if let Some(ref domain) = policy.cookie_domain {
        if !domain.trim().is_empty() {
            cookie.push_str(&format!("; Domain={}", domain.trim()));
        }
    }
    cookie
}

/// Extracts the refresh cookie value from incoming HTTP `Cookie` header(s).
pub fn extract_cookie_value(headers: &[(String, String)], cookie_name: &str) -> Option<String> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            for part in v.split(';') {
                if let Some((name, val)) = part.trim().split_once('=') {
                    if name.trim() == cookie_name {
                        let trimmed = val.trim();
                        if !trimmed.is_empty() {
                            return Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::KevyStorage;

    #[tokio::test]
    async fn test_refresh_rotation_and_reuse_detection_revokes_family() {
        let storage = KevyStorage::new_in_memory().expect("kevy");
        let created = create_session(&storage, "app1", "user-1", 3600, None, None)
            .await
            .expect("create session");

        // First rotation succeeds
        let r1 = rotate_refresh_token(&storage, "app1", &created.refresh_token, 3600)
            .await
            .expect("rotate 1");
        let new_tok = match r1 {
            RefreshOutcome::Rotated { new_refresh_token, .. } => new_refresh_token,
            other => panic!("Expected Rotated, got {:?}", other),
        };

        // Replaying the old token triggers ReusedCompromised and revokes the whole family
        let replay = rotate_refresh_token(&storage, "app1", &created.refresh_token, 3600)
            .await
            .expect("replay");
        assert!(matches!(replay, RefreshOutcome::ReusedCompromised { .. }));

        // The successor token must now also be rejected because the family was revoked!
        let after_revoke = rotate_refresh_token(&storage, "app1", &new_tok, 3600)
            .await
            .expect("after revoke");
        assert!(matches!(after_revoke, RefreshOutcome::Invalid));
    }
}
