//! Purpose-Scoped OTPs (Email Verification, Password Reset, Magic-Link Login)
//!
//! Stored exclusively in `internal-storage` using SHA-256 hashed keys.
//! 6-digit numeric codes are strictly bound to `(app_id, purpose, email_normalized)`
//! with a maximum of 5 verification attempts to prevent brute-force / cross-user enumeration.

use anyhow::{anyhow, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::auth_core::{generate_opaque_token, normalize_email, sha256_hex};
use crate::storage::FluxStorage;

const MAX_CODE_ATTEMPTS: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpPurpose {
    VerifyEmail,
    PasswordReset,
    MagicLogin,
}

impl OtpPurpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::VerifyEmail => "verify_email",
            Self::PasswordReset => "password_reset",
            Self::MagicLogin => "magic_login",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtpTokenRecord {
    pub app_id: String,
    pub user_id: Option<String>,
    pub email: String,
    pub purpose: OtpPurpose,
    pub redirect_uri: Option<String>,
    pub code_key: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OtpCodeRecord {
    pub code_hash: String,
    pub token_key: String,
    pub attempts: u32,
    pub max_attempts: u32,
    #[serde(default)]
    pub expires_at_epoch: u64,
}

#[derive(Debug, Clone)]
pub struct IssuedOtp {
    pub token: String,
    pub code: String,
    pub ttl_secs: u64,
}

/// Generates a CSPRNG 6-digit numeric code (100000..=999999).
pub fn generate_6digit_code() -> String {
    let mut buf = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let num = u32::from_le_bytes(buf);
    format!("{:06}", (num % 900_000) + 100_000)
}

fn token_storage_key(token: &str) -> String {
    format!("authn:otp:tok:{}", sha256_hex(token.trim()))
}

fn code_storage_key(app_id: &str, purpose: OtpPurpose, email_norm: &str) -> String {
    format!(
        "authn:otp:code:{}:{}:{}",
        app_id,
        purpose.as_str(),
        sha256_hex(email_norm)
    )
}

/// Mints a purpose-scoped high-entropy token + email-bound 6-digit code in `internal-storage`.
pub async fn issue_otp(
    storage: &dyn FluxStorage,
    app_id: &str,
    user_id: Option<String>,
    email: &str,
    purpose: OtpPurpose,
    redirect_uri: Option<String>,
    ttl_secs: u64,
) -> Result<IssuedOtp> {
    let email_norm = normalize_email(email);
    let token = generate_opaque_token();
    let code = generate_6digit_code();

    let tok_key = token_storage_key(&token);
    let c_key = code_storage_key(app_id, purpose, &email_norm);

    let tok_rec = OtpTokenRecord {
        app_id: app_id.to_string(),
        user_id,
        email: email.trim().to_string(),
        purpose,
        redirect_uri,
        code_key: c_key.clone(),
        created_at: chrono::Utc::now().to_rfc3339(),
    };

    let ttl = ttl_secs.max(60);
    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let code_rec = OtpCodeRecord {
        code_hash: sha256_hex(&code),
        token_key: tok_key.clone(),
        attempts: 0,
        max_attempts: MAX_CODE_ATTEMPTS,
        expires_at_epoch: now_epoch.saturating_add(ttl),
    };
    storage
        .set(&tok_key, &serde_json::to_string(&tok_rec)?, ttl)
        .await?;
    storage
        .set(&c_key, &serde_json::to_string(&code_rec)?, ttl)
        .await?;

    Ok(IssuedOtp {
        token,
        code,
        ttl_secs: ttl,
    })
}

/// Atomically redeems an opaque link token via `GETDEL`, verifying both `app_id` and `purpose`.
pub async fn redeem_otp_token(
    storage: &dyn FluxStorage,
    app_id: &str,
    expected_purpose: OtpPurpose,
    token: &str,
) -> Result<Option<OtpTokenRecord>> {
    let clean = token.trim();
    if clean.is_empty() {
        return Ok(None);
    }
    let tok_key = token_storage_key(clean);
    let Some(raw) = storage.get_del(&tok_key).await? else {
        return Ok(None);
    };
    let rec: OtpTokenRecord = serde_json::from_str(&raw)
        .map_err(|e| anyhow!("Corrupt OTP token record: {}", e))?;

    if rec.app_id != app_id || rec.purpose != expected_purpose {
        return Ok(None);
    }

    // Invalidate companion 6-digit code so it cannot be reused
    let _ = storage.delete(&rec.code_key).await;
    Ok(Some(rec))
}

/// Redeems an email-bound 6-digit OTP code with constant-time hash comparison and 5-attempt cap.
pub async fn redeem_otp_code(
    storage: &dyn FluxStorage,
    app_id: &str,
    expected_purpose: OtpPurpose,
    email: &str,
    code: &str,
    ttl_secs: u64,
) -> Result<Option<OtpTokenRecord>> {
    let email_norm = normalize_email(email);
    let clean_code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    if clean_code.len() != 6 || email_norm.is_empty() {
        return Ok(None);
    }

    let c_key = code_storage_key(app_id, expected_purpose, &email_norm);
    let Some(raw_code) = storage.get(&c_key).await? else {
        return Ok(None);
    };
    let mut code_rec: OtpCodeRecord = serde_json::from_str(&raw_code)
        .map_err(|e| anyhow!("Corrupt OTP code record: {}", e))?;

    let candidate_hash = sha256_hex(&clean_code);
    let matched: bool = candidate_hash
        .as_bytes()
        .ct_eq(code_rec.code_hash.as_bytes())
        .into();

    if !matched {
        code_rec.attempts = code_rec.attempts.saturating_add(1);
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let remaining_ttl = if code_rec.expires_at_epoch > 0 {
            code_rec.expires_at_epoch.saturating_sub(now_epoch)
        } else {
            ttl_secs.max(1)
        };
        if code_rec.attempts >= code_rec.max_attempts || remaining_ttl == 0 {
            // Burn both code and link token after max failed attempts or expiry
            let _ = storage.delete(&c_key).await;
            let _ = storage.delete(&code_rec.token_key).await;
        } else {
            // Preserve remaining TTL rather than resetting to full window on wrong guesses
            let _ = storage
                .set(&c_key, &serde_json::to_string(&code_rec)?, remaining_ttl)
                .await;
        }
        return Ok(None);
    }

    // Matched! Atomically consume the token record and delete the code record.
    let _ = storage.delete(&c_key).await;
    let Some(raw_tok) = storage.get_del(&code_rec.token_key).await? else {
        return Ok(None);
    };
    let rec: OtpTokenRecord = serde_json::from_str(&raw_tok)
        .map_err(|e| anyhow!("Corrupt OTP token record: {}", e))?;

    if rec.app_id != app_id || rec.purpose != expected_purpose {
        return Ok(None);
    }

    Ok(Some(rec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::KevyStorage;

    #[tokio::test]
    async fn test_otp_purpose_isolation_and_attempt_cap() {
        let storage = KevyStorage::new_in_memory().expect("kevy");
        let issued = issue_otp(
            &storage,
            "app_a",
            Some("user-1".to_string()),
            "Alice@Example.com",
            OtpPurpose::PasswordReset,
            None,
            900,
        )
        .await
        .expect("issue otp");

        // Wrong purpose must be rejected (and NOT allow cross-purpose redemption)
        let wrong_purpose = redeem_otp_code(
            &storage,
            "app_a",
            OtpPurpose::MagicLogin,
            "alice@example.com",
            &issued.code,
            900,
        )
        .await
        .expect("redeem");
        assert!(wrong_purpose.is_none());

        // 5 wrong guesses must burn the OTP
        for _ in 0..5 {
            let res = redeem_otp_code(
                &storage,
                "app_a",
                OtpPurpose::PasswordReset,
                "alice@example.com",
                "000000",
                900,
            )
            .await
            .expect("wrong guess");
            assert!(res.is_none());
        }

        // Now even the real code must fail
        let after_burn = redeem_otp_code(
            &storage,
            "app_a",
            OtpPurpose::PasswordReset,
            "alice@example.com",
            &issued.code,
            900,
        )
        .await
        .expect("after burn");
        assert!(after_burn.is_none());
    }
}
