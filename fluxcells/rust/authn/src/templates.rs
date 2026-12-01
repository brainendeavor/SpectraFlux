//! Branded HTML & Plain-Text Email Templates for AuthN OTP Flows
//! (`verify_email`, `password_reset`, `magic_login`)

use serde::{Deserialize, Serialize};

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
pub struct EmailBranding {
    pub app_name: String,
    pub logo_url: Option<String>,
    pub accent_color: Option<String>,
    pub base_url: String,
}

impl Default for EmailBranding {
    fn default() -> Self {
        Self {
            app_name: "Auth Service".to_string(),
            logo_url: None,
            accent_color: Some("#38bdf8".to_string()),
            base_url: "http://127.0.0.1:8081".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedOtpEmail {
    pub subject: String,
    pub html_body: String,
    pub text_body: String,
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

pub fn sanitize_url(url: &str) -> String {
    let trimmed = url.trim();
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return "#".to_string();
    }
    let mut safe = String::with_capacity(trimmed.len());
    for c in trimmed.chars() {
        match c {
            '"' => safe.push_str("%22"),
            '\'' => safe.push_str("%27"),
            '<' => safe.push_str("%3C"),
            '>' => safe.push_str("%3E"),
            ' ' => safe.push_str("%20"),
            '`' => safe.push_str("%60"),
            _ => safe.push(c),
        }
    }
    safe
}

pub fn render_otp_email(
    branding: &EmailBranding,
    email: &str,
    purpose: OtpPurpose,
    token: &str,
    code: &str,
    ttl_secs: u64,
    mount_path: &str,
) -> RenderedOtpEmail {
    let base = branding.base_url.trim_end_matches('/');
    let mount = mount_path.trim_end_matches('/');
    let action_url = match purpose {
        OtpPurpose::VerifyEmail => format!("{}{}/verify-email?token={}", base, mount, token),
        OtpPurpose::PasswordReset => format!("{}{}/password/reset?token={}", base, mount, token),
        OtpPurpose::MagicLogin => format!("{}{}/magic-link/verify?token={}", base, mount, token),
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

    let mins = (ttl_secs / 60).max(1);
    let app_name = if branding.app_name.trim().is_empty() {
        "Auth Service"
    } else {
        branding.app_name.trim()
    };
    let safe_app = escape_html(app_name);
    let safe_email = escape_html(email);
    let safe_url = sanitize_url(&action_url);
    let raw_accent = branding.accent_color.as_deref().unwrap_or("#38bdf8");
    let accent = if raw_accent.starts_with('#') && (raw_accent.len() == 4 || raw_accent.len() == 7) {
        raw_accent
    } else {
        "#38bdf8"
    };

    let subject = format!("{} - {} ({})", app_name, title, code);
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
</html>"#
    );

    let text_body = format!(
        "{} - {}\n\n{}\nAccount: {}\n\nVerification Code: {}\nOr open: {}\n\nValid for {} minutes (single-use).",
        app_name, title, intro, email, code, action_url, mins
    );

    RenderedOtpEmail {
        subject,
        html_body,
        text_body,
    }
}
