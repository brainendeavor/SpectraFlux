//! Argon2id Password Hashing & Constant-Time Anti-Enumeration Verification
//!
//! Runs CPU-intensive Argon2id operations on `tokio::task::spawn_blocking` guarded
//! by a bounded semaphore so async HTTP/broker worker threads are never starved.

use anyhow::{anyhow, Result};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use std::sync::OnceLock;
use tokio::sync::Semaphore;

/// OWASP recommended Argon2id baseline: 19 MiB memory, 2 iterations, 1 lane.
const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

fn argon2_instance() -> Result<Argon2<'static>> {
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, None)
        .map_err(|e| anyhow!("Invalid Argon2id parameters: {}", e))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn hash_semaphore() -> &'static Semaphore {
    static SEM: OnceLock<Semaphore> = OnceLock::new();
    SEM.get_or_init(|| {
        let permits = std::thread::available_parallelism()
            .map(|n| n.get().saturating_mul(2))
            .unwrap_or(8)
            .clamp(4, 32);
        Semaphore::new(permits)
    })
}

/// Pre-computed dummy Argon2id hash generated once at startup so login requests for
/// non-existent or passwordless accounts execute identical Argon2id work (anti-enumeration).
pub fn dummy_password_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = argon2_instance().unwrap_or_else(|_| Argon2::default());
        argon2
            .hash_password(b"spectra_dummy_anti_enumeration_secret", &salt)
            .map(|h| h.to_string())
            .unwrap_or_else(|_| {
                "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()
            })
    })
}

/// Hashes a plaintext password using Argon2id (PHC string format) on a blocking thread.
pub async fn hash_password(password: String) -> Result<String> {
    let _permit = hash_semaphore()
        .acquire()
        .await
        .map_err(|_| anyhow!("Password hashing semaphore closed"))?;

    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = argon2_instance()?;
        let hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| anyhow!("Argon2id hashing failed: {}", e))?;
        Ok(hash.to_string())
    })
    .await
    .map_err(|e| anyhow!("Argon2id blocking task join error: {}", e))?
}

/// Verifies a plaintext password against a PHC hash (or the startup dummy hash if `stored_hash` is `None`).
/// Always executes the Argon2id verification work to prevent timing-based account enumeration.
pub async fn verify_password_constant_time(
    password: String,
    stored_hash: Option<String>,
) -> Result<bool> {
    let _permit = hash_semaphore()
        .acquire()
        .await
        .map_err(|_| anyhow!("Password verification semaphore closed"))?;

    tokio::task::spawn_blocking(move || {
        let (target_hash, is_dummy) = match stored_hash.as_deref() {
            Some(h) if !h.trim().is_empty() => (h, false),
            _ => (dummy_password_hash(), true),
        };

        let parsed = match PasswordHash::new(target_hash) {
            Ok(p) => p,
            Err(_) => {
                // Fall back to dummy hash so malformed stored hashes still consume constant time
                let dummy = PasswordHash::new(dummy_password_hash())
                    .map_err(|e| anyhow!("Dummy password hash invalid: {}", e))?;
                let _ = Argon2::default().verify_password(password.as_bytes(), &dummy);
                return Ok(false);
            }
        };

        let verified = Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok();

        Ok(!is_dummy && verified)
    })
    .await
    .map_err(|e| anyhow!("Argon2id verification task join error: {}", e))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_argon2id_hash_and_verify_roundtrip() {
        let hash = hash_password("CorrectHorseBatteryStaple!42".to_string())
            .await
            .expect("hashing should succeed");
        assert!(hash.starts_with("$argon2id$"));

        let ok = verify_password_constant_time(
            "CorrectHorseBatteryStaple!42".to_string(),
            Some(hash.clone()),
        )
        .await
        .expect("verify should succeed");
        assert!(ok);

        let wrong = verify_password_constant_time("WrongPassword!99".to_string(), Some(hash))
            .await
            .expect("verify should succeed");
        assert!(!wrong);
    }

    #[tokio::test]
    async fn test_constant_time_dummy_verify_returns_false() {
        let ok = verify_password_constant_time("any-password-123".to_string(), None)
            .await
            .expect("dummy verify should succeed");
        assert!(!ok);
    }
}
