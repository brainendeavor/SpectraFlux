//! PostgreSQL Identity & RBAC Repository (`auth_users` & `auth_user_roles`)
//!
//! Strict UUIDv7 `user_id` keying with zero hardcoded roles.

use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::auth_core::normalize_email;

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub app_id: String,
    pub email: String,
    pub email_normalized: String,
    pub password_hash: Option<String>,
    pub email_verified_at: Option<DateTime<Utc>>,
    pub status: String,
    pub failed_login_count: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub metadata: serde_json::Value,
}

impl AuthUser {
    pub fn is_locked(&self) -> bool {
        self.locked_until
            .map(|until| until > Utc::now())
            .unwrap_or(false)
    }

    pub fn is_verified(&self) -> bool {
        self.email_verified_at.is_some()
    }

    pub fn org_id(&self) -> Option<String> {
        self.metadata
            .get("org_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    }
}

#[derive(Debug, Clone, Default)]
pub struct UserRolesPermissions {
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
}

#[cfg(feature = "postgres")]
pub async fn find_user_by_email(
    pool: &deadpool_postgres::Pool,
    app_id: &str,
    email: &str,
) -> Result<Option<AuthUser>> {
    let client = pool.get().await?;
    let email_norm = normalize_email(email);
    let row_opt = client
        .query_opt(
            "SELECT id, app_id, email, email_normalized, password_hash, email_verified_at, status, failed_login_count, locked_until, metadata
             FROM auth_users
             WHERE app_id = $1 AND email_normalized = $2",
            &[&app_id, &email_norm],
        )
        .await?;

    Ok(row_opt.map(|r| AuthUser {
        id: r.get(0),
        app_id: r.get(1),
        email: r.get(2),
        email_normalized: r.get(3),
        password_hash: r.get(4),
        email_verified_at: r.get(5),
        status: r.get(6),
        failed_login_count: r.get(7),
        locked_until: r.get(8),
        metadata: r.get(9),
    }))
}

#[cfg(feature = "postgres")]
pub async fn find_user_by_id(
    pool: &deadpool_postgres::Pool,
    app_id: &str,
    user_id: Uuid,
) -> Result<Option<AuthUser>> {
    let client = pool.get().await?;
    let row_opt = client
        .query_opt(
            "SELECT id, app_id, email, email_normalized, password_hash, email_verified_at, status, failed_login_count, locked_until, metadata
             FROM auth_users
             WHERE app_id = $1 AND id = $2",
            &[&app_id, &user_id],
        )
        .await?;

    Ok(row_opt.map(|r| AuthUser {
        id: r.get(0),
        app_id: r.get(1),
        email: r.get(2),
        email_normalized: r.get(3),
        password_hash: r.get(4),
        email_verified_at: r.get(5),
        status: r.get(6),
        failed_login_count: r.get(7),
        locked_until: r.get(8),
        metadata: r.get(9),
    }))
}

#[cfg(feature = "postgres")]
pub async fn create_user(
    pool: &deadpool_postgres::Pool,
    app_id: &str,
    email: &str,
    password_hash: Option<&str>,
    status: &str,
    verified: bool,
    default_roles: &[String],
    default_permissions: &[String],
) -> Result<AuthUser> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;

    let id = Uuid::now_v7();
    let trimmed_email = email.trim();
    let email_norm = normalize_email(trimmed_email);
    let verified_at: Option<DateTime<Utc>> = if verified { Some(Utc::now()) } else { None };
    let empty_meta = serde_json::json!({});

    tx.execute(
        "INSERT INTO auth_users (id, app_id, email, email_normalized, password_hash, email_verified_at, status, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        &[
            &id,
            &app_id,
            &trimmed_email,
            &email_norm,
            &password_hash,
            &verified_at,
            &status,
            &empty_meta,
        ],
    )
    .await?;

    if !default_roles.is_empty() || !default_permissions.is_empty() {
        let roles_json = serde_json::to_value(default_roles)?;
        let perms_json = serde_json::to_value(default_permissions)?;
        let user_id_str = id.to_string();
        tx.execute(
            "INSERT INTO auth_user_roles (user_id, app_id, roles, permissions)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (user_id, app_id) DO UPDATE SET roles = EXCLUDED.roles, permissions = EXCLUDED.permissions, updated_at = NOW()",
            &[&user_id_str, &app_id, &roles_json, &perms_json],
        )
        .await?;
    }

    tx.commit().await?;

    Ok(AuthUser {
        id,
        app_id: app_id.to_string(),
        email: trimmed_email.to_string(),
        email_normalized: email_norm,
        password_hash: password_hash.map(|s| s.to_string()),
        email_verified_at: verified_at,
        status: status.to_string(),
        failed_login_count: 0,
        locked_until: None,
        metadata: empty_meta,
    })
}

/// Queries `auth_user_roles` strictly by `(user_id, app_id)`.
/// If no row exists, returns the app's configured `default_roles` (no hardcoded roles!).
#[cfg(feature = "postgres")]
pub async fn load_user_roles(
    pool: &deadpool_postgres::Pool,
    app_id: &str,
    user_id: &str,
    default_roles: &[String],
) -> Result<UserRolesPermissions> {
    let client = pool.get().await?;
    let row_opt = client
        .query_opt(
            "SELECT roles, permissions FROM auth_user_roles WHERE user_id = $1 AND app_id = $2",
            &[&user_id, &app_id],
        )
        .await?;

    match row_opt {
        Some(row) => {
            let roles_val: serde_json::Value = row.get(0);
            let perms_val: serde_json::Value = row.get(1);
            let roles = roles_val
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let permissions = perms_val
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            Ok(UserRolesPermissions { roles, permissions })
        }
        None => Ok(UserRolesPermissions {
            roles: default_roles.to_vec(),
            permissions: Vec::new(),
        }),
    }
}

#[cfg(feature = "postgres")]
pub async fn record_failed_login(
    pool: &deadpool_postgres::Pool,
    user_id: Uuid,
    max_failed_logins: u32,
    lockout_duration_secs: u64,
) -> Result<()> {
    let client = pool.get().await?;
    let max_i32 = max_failed_logins as i32;
    let lock_secs = lockout_duration_secs as i64;
    client
        .execute(
            "UPDATE auth_users
             SET failed_login_count = failed_login_count + 1,
                 locked_until = CASE
                     WHEN failed_login_count + 1 >= $2 THEN NOW() + ($3 * INTERVAL '1 second')
                     ELSE locked_until
                 END,
                 updated_at = NOW()
             WHERE id = $1",
            &[&user_id, &max_i32, &lock_secs],
        )
        .await?;
    Ok(())
}

#[cfg(feature = "postgres")]
pub async fn reset_failed_logins(pool: &deadpool_postgres::Pool, user_id: Uuid) -> Result<()> {
    let client = pool.get().await?;
    client
        .execute(
            "UPDATE auth_users SET failed_login_count = 0, locked_until = NULL, updated_at = NOW() WHERE id = $1",
            &[&user_id],
        )
        .await?;
    Ok(())
}

#[cfg(feature = "postgres")]
pub async fn mark_email_verified(pool: &deadpool_postgres::Pool, user_id: Uuid) -> Result<()> {
    let client = pool.get().await?;
    client
        .execute(
            "UPDATE auth_users
             SET email_verified_at = COALESCE(email_verified_at, NOW()),
                 status = CASE WHEN status = 'invited' THEN 'active' ELSE status END,
                 updated_at = NOW()
             WHERE id = $1",
            &[&user_id],
        )
        .await?;
    Ok(())
}

#[cfg(feature = "postgres")]
pub async fn update_password(
    pool: &deadpool_postgres::Pool,
    user_id: Uuid,
    new_password_hash: &str,
) -> Result<()> {
    let client = pool.get().await?;
    client
        .execute(
            "UPDATE auth_users
             SET password_hash = $2,
                 email_verified_at = COALESCE(email_verified_at, NOW()),
                 status = CASE WHEN status = 'invited' THEN 'active' ELSE status END,
                 failed_login_count = 0,
                 locked_until = NULL,
                 password_changed_at = NOW(),
                 updated_at = NOW()
             WHERE id = $1",
            &[&user_id, &new_password_hash],
        )
        .await?;
    Ok(())
}

#[cfg(feature = "postgres")]
pub async fn update_user_status(
    pool: &deadpool_postgres::Pool,
    app_id: &str,
    user_id: Uuid,
    status: &str,
) -> Result<bool> {
    if !matches!(status, "active" | "invited" | "disabled") {
        return Err(anyhow!("Invalid user status '{}'", status));
    }
    let client = pool.get().await?;
    let updated = client
        .execute(
            "UPDATE auth_users SET status = $3, updated_at = NOW() WHERE id = $1 AND app_id = $2",
            &[&user_id, &app_id, &status],
        )
        .await?;
    Ok(updated > 0)
}

#[cfg(feature = "postgres")]
pub async fn upsert_user_roles(
    pool: &deadpool_postgres::Pool,
    app_id: &str,
    user_id: &str,
    roles: &[String],
    permissions: &[String],
) -> Result<()> {
    let client = pool.get().await?;
    let roles_json = serde_json::to_value(roles)?;
    let perms_json = serde_json::to_value(permissions)?;
    client
        .execute(
            "INSERT INTO auth_user_roles (user_id, app_id, roles, permissions, updated_at)
             VALUES ($1, $2, $3, $4, NOW())
             ON CONFLICT (user_id, app_id)
             DO UPDATE SET roles = EXCLUDED.roles, permissions = EXCLUDED.permissions, updated_at = NOW()",
            &[&user_id, &app_id, &roles_json, &perms_json],
        )
        .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct PasskeyRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub app_id: String,
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub sign_count: i64,
    pub transports: Vec<String>,
    pub aaguid: Option<String>,
    pub device_name: Option<String>,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

#[cfg(feature = "postgres")]
#[allow(clippy::too_many_arguments)]
pub async fn insert_passkey(
    pool: &deadpool_postgres::Pool,
    user_id: Uuid,
    app_id: &str,
    credential_id: &[u8],
    public_key_cose: &[u8],
    sign_count: u32,
    transports: &[String],
    aaguid: Option<&str>,
    device_name: Option<&str>,
    backup_eligible: bool,
    backup_state: bool,
) -> Result<Uuid> {
    let client = pool.get().await?;
    let id = Uuid::now_v7();
    let sc = sign_count as i64;
    let transports_json = serde_json::to_value(transports)?;
    client
        .execute(
            "INSERT INTO auth_passkeys (id, user_id, app_id, credential_id, public_key_cose, sign_count, transports, aaguid, device_name, backup_eligible, backup_state)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            &[
                &id,
                &user_id,
                &app_id,
                &credential_id,
                &public_key_cose,
                &sc,
                &transports_json,
                &aaguid,
                &device_name,
                &backup_eligible,
                &backup_state,
            ],
        )
        .await?;
    Ok(id)
}

#[cfg(feature = "postgres")]
pub async fn find_passkey_by_credential_id(
    pool: &deadpool_postgres::Pool,
    app_id: &str,
    credential_id: &[u8],
) -> Result<Option<PasskeyRow>> {
    let client = pool.get().await?;
    let row_opt = client
        .query_opt(
            "SELECT id, user_id, app_id, credential_id, public_key_cose, sign_count, transports, aaguid, device_name, backup_eligible, backup_state, created_at, last_used_at
             FROM auth_passkeys
             WHERE app_id = $1 AND credential_id = $2",
            &[&app_id, &credential_id],
        )
        .await?;

    Ok(row_opt.map(|r| {
        let t_val: serde_json::Value = r.get(6);
        let transports = t_val
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        PasskeyRow {
            id: r.get(0),
            user_id: r.get(1),
            app_id: r.get(2),
            credential_id: r.get(3),
            public_key_cose: r.get(4),
            sign_count: r.get(5),
            transports,
            aaguid: r.get(7),
            device_name: r.get(8),
            backup_eligible: r.get(9),
            backup_state: r.get(10),
            created_at: r.get(11),
            last_used_at: r.get(12),
        }
    }))
}

#[cfg(feature = "postgres")]
pub async fn list_user_passkeys(
    pool: &deadpool_postgres::Pool,
    app_id: &str,
    user_id: Uuid,
) -> Result<Vec<PasskeyRow>> {
    let client = pool.get().await?;
    let rows = client
        .query(
            "SELECT id, user_id, app_id, credential_id, public_key_cose, sign_count, transports, aaguid, device_name, backup_eligible, backup_state, created_at, last_used_at
             FROM auth_passkeys
             WHERE app_id = $1 AND user_id = $2
             ORDER BY created_at DESC",
            &[&app_id, &user_id],
        )
        .await?;

    Ok(rows
        .into_iter()
        .map(|r| {
            let t_val: serde_json::Value = r.get(6);
            let transports = t_val
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            PasskeyRow {
                id: r.get(0),
                user_id: r.get(1),
                app_id: r.get(2),
                credential_id: r.get(3),
                public_key_cose: r.get(4),
                sign_count: r.get(5),
                transports,
                aaguid: r.get(7),
                device_name: r.get(8),
                backup_eligible: r.get(9),
                backup_state: r.get(10),
                created_at: r.get(11),
                last_used_at: r.get(12),
            }
        })
        .collect())
}

#[cfg(feature = "postgres")]
pub async fn update_passkey_usage(
    pool: &deadpool_postgres::Pool,
    passkey_id: Uuid,
    new_sign_count: u32,
    backup_state: bool,
) -> Result<()> {
    let client = pool.get().await?;
    let sc = new_sign_count as i64;
    client
        .execute(
            "UPDATE auth_passkeys SET sign_count = $2, backup_state = $3, last_used_at = NOW() WHERE id = $1",
            &[&passkey_id, &sc, &backup_state],
        )
        .await?;
    Ok(())
}

#[cfg(feature = "postgres")]
pub async fn delete_user_passkey(
    pool: &deadpool_postgres::Pool,
    app_id: &str,
    user_id: Uuid,
    passkey_id: Uuid,
) -> Result<bool> {
    let client = pool.get().await?;
    let deleted = client
        .execute(
            "DELETE FROM auth_passkeys WHERE id = $1 AND app_id = $2 AND user_id = $3",
            &[&passkey_id, &app_id, &user_id],
        )
        .await?;
    Ok(deleted > 0)
}
