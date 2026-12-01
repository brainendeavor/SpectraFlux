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
use crate::mailer::{send_transactional_email, MailerConfig};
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

    let code_rec = OtpCodeRecord {
        code_hash: sha256_hex(&code),
        token_key: tok_key.clone(),
        attempts: 0,
        max_attempts: MAX_CODE_ATTEMPTS,
    };

    let ttl = ttl_secs.max(60);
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
        if code_rec.attempts >= code_rec.max_attempts {
            // Burn both code and link token after max failed attempts
            let _ = storage.delete(&c_key).await;
            let _ = storage.delete(&code_rec.token_key).await;
        } else {
            let _ = storage
                .set(&c_key, &serde_json::to_string(&code_rec)?, ttl_secs.max(60))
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

/// Renders and sends a branded transactional email for the given OTP purpose.
pub async fn send_otp_email(
    mailer_cfg: &MailerConfig,
    email: &str,
    purpose: OtpPurpose,
    otp: &IssuedOtp,
    mount_path: &str,
) -> std::result::Result<(), String> {
    let base = mailer_cfg.base_url.trim_end_matches('/');
    let mount = mount_path.trim_end_matches('/');
    let action_url = match purpose {
        OtpPurpose::VerifyEmail => format!("{}{}/verify-email?token={}", base, mount, otp.token),
        OtpPurpose::PasswordReset => format!("{}{}/password/reset?token={}", base, mount, otp.token),
        OtpPurpose::MagicLogin => format!("{}{}/magic-link/verify?token={}", base, mount, otp.token),
    };

    let (title, action_label, intro) = match purpose {
        OtpPurpose::VerifyEmail => (
            "Verify Your Email",
            "Verify Email Address",
            "Please verify your email address to activate your account.",
        ),
        OtpPurpose::PasswordReset => (
            "Reset Your Password",
            "Reset Password",
            "We received a request to set or reset the password for your account.",
        ),
        OtpPurpose::MagicLogin => (
            "Sign In Link",
            "Sign In Directly",
            "Use the verification code or link below to sign in.",
        ),
    };

    let mins = (otp.ttl_secs / 60).max(1);
    let safe_app = fluxcell_magic_link::escape_html(&mailer_cfg.app_name);
    let safe_email = fluxcell_magic_link::escape_html(email);
    let safe_url = fluxcell_magic_link::sanitize_url(&action_url);
    let accent = mailer_cfg.accent_color.as_deref().unwrap_or("#38bdf8");

    let subject = format!("{} - {} ({})", mailer_cfg.app_name, title, otp.code);
    let html_body = format!(
        r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>{safe_app} - {title}</title></head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; padding: 24px; background: #0f172a; color: #f8fafc;">
  <div style="max-width: 480px; margin: 0 auto; background: #1e293b; padding: 32px; border-radius: 12px; border: 1px solid #334155;">
    <h2 style="margin-top: 0; color: {accent}; text-align: center; font-size: 20px; font-weight: 700;">{safe_app} — {title}</h2>
    <p style="text-align: center; color: #cbd5e1; font-size: 14px;">{intro}<br/>Account: <strong>{safe_email}</strong></p>
    <div style="margin: 24px 0; text-align: center; background: #0f172a; padding: 20px; border-radius: 8px; border: 1px solid #334155;">
      <div style="font-size: 11px; font-family: monospace; text-transform: uppercase; letter-spacing: 1.5px; color: #94a3b8; margin-bottom: 8px;">Verification Code</div>
      <div style="font-family: monospace; font-size: 32px; font-weight: 700; letter-spacing: 6px; color: {accent};">{code}</div>
    </div>
    <div style="margin: 24px 0; text-align: center;">
      <a href="{safe_url}" style="background: {accent}; color: #0f172a; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: 600; display: inline-block;">{action_label}</a>
    </div>
    <p style="color: #94a3b8; font-size: 13px; text-align: center;">Valid for {mins} minutes and single-use only.</p>
  </div>
</body>
</html>"#,
        code = otp.code
    );

    let text_body = format!(
        "{} - {}\n\n{}\nAccount: {}\n\nVerification Code: {}\nOr open: {}\n\nValid for {} minutes (single-use).",
        mailer_cfg.app_name, title, intro, email, otp.code, action_url, mins
    );

    send_transactional_email(mailer_cfg, email, &subject, &html_body, &text_body).await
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
