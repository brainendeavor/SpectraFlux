//! Shared Authentication Core (`runtime::auth_core`)
//!
//! Provides the cryptographic, session, OTP, rate-limiting, JWT/JWKS, and PostgreSQL
//! identity primitives powering the built-in `authn` fluxcell.
//!
//! Architectural invariants:
//! - Ephemeral state (OTPs, refresh tokens, sessions, rate-limits) lives strictly in `internal-storage`.
//! - Durable identity, roles, and signing keys live strictly in PostgreSQL.
//! - Zero app-specific hardcoding; all policies resolve from `[auth]` / `[auth.apps.<app_id>]`.

pub mod detections;
pub mod jwt;
pub mod otp;
pub mod passkeys;
pub mod password;
pub mod ratelimit;
pub mod repo;
pub mod session;

use sha2::{Digest, Sha256};

/// Normalizes an email address for case-insensitive lookups and unique indexes.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// Computes a lowercase hex SHA-256 digest (used to hash opaque tokens before storing in `internal-storage`).
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Generates a 256-bit cryptographically random URL-safe token (43 base64url chars without padding).
pub fn generate_opaque_token() -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rand::RngCore;

    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
