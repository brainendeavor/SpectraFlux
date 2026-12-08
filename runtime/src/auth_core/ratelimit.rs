//! Fixed-Window Rate Limiting in `internal-storage`
//!
//! Protects login, registration, password-reset, and magic-link endpoints against
//! credential stuffing, enumeration bursts, and email-sending abuse.

use anyhow::Result;

use crate::auth_core::sha256_hex;
use crate::storage::FluxStorage;

#[derive(Debug, Clone)]
pub struct RateLimitResult {
    pub allowed: bool,
    pub count: u64,
    pub limit: u64,
    pub retry_after_secs: u64,
}

/// Checks and increments a fixed-window counter in `internal-storage`.
/// Key format: `authn:rl:<scope>:<app_id>:<sha256(subject)>`
pub async fn check_rate_limit(
    storage: &dyn FluxStorage,
    scope: &str,
    app_id: &str,
    subject: &str,
    limit: u64,
    window_secs: u64,
) -> Result<RateLimitResult> {
    let key = format!("authn:rl:{}:{}:{}", scope, app_id, sha256_hex(subject));
    let ttl = window_secs.max(1);

    // Atomic increment via FluxStorage::execute_cmd("INCR") to eliminate TOCTOU races
    // and avoid sliding-window TTL resets on every request.
    let next = match storage.execute_cmd("INCR", &[key.clone()]).await {
        Ok(val) => {
            let count = val.as_u64().or_else(|| val.as_i64().map(|n| n.max(0) as u64)).unwrap_or(1);
            if count == 1 {
                // Set fixed window expiry on first hit in this window
                let _ = storage.set(&key, &count.to_string(), ttl).await;
            }
            count
        }
        Err(_) => {
            let current: u64 = storage
                .get(&key)
                .await?
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let n = current.saturating_add(1);
            let _ = storage.set(&key, &n.to_string(), ttl).await;
            n
        }
    };

    if next > limit {
        return Ok(RateLimitResult {
            allowed: false,
            count: next,
            limit,
            retry_after_secs: window_secs,
        });
    }

    Ok(RateLimitResult {
        allowed: true,
        count: next,
        limit,
        retry_after_secs: 0,
    })
}

/// Extracts client IP safely:
/// 1. When `FLUX_TRUST_PROXY_HEADERS=true` is explicitly enabled, trusts `CF-Connecting-IP`, `X-Real-IP`, `X-Forwarded-For`.
/// 2. Otherwise prefers the verified TCP peer IP injected by the Hyper accept loop (`x-spectra-peer-ip`),
///    preventing unauthenticated clients from bypassing rate limits by spoofing proxy headers.
pub fn extract_client_ip(headers: &[(String, String)]) -> String {
    let trust_proxy = std::env::var("FLUX_TRUST_PROXY_HEADERS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if trust_proxy {
        for target in ["cf-connecting-ip", "x-real-ip", "x-forwarded-for"] {
            for (k, v) in headers {
                if k.eq_ignore_ascii_case(target) {
                    let first = v.split(',').next().unwrap_or("").trim();
                    if !first.is_empty() {
                        return first.to_string();
                    }
                }
            }
        }
    }

    for (k, v) in headers {
        if k.eq_ignore_ascii_case("x-spectra-peer-ip") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }

    "unknown".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::KevyStorage;

    #[tokio::test]
    async fn test_rate_limit_enforces_cap() {
        let storage = KevyStorage::new_in_memory().expect("kevy");
        for i in 1..=3 {
            let res = check_rate_limit(&storage, "login_ip", "app1", "1.2.3.4", 3, 60)
                .await
                .expect("rl");
            assert!(res.allowed);
            assert_eq!(res.count, i);
        }
        let blocked = check_rate_limit(&storage, "login_ip", "app1", "1.2.3.4", 3, 60)
            .await
            .expect("rl blocked");
        assert!(!blocked.allowed);
        assert_eq!(blocked.retry_after_secs, 60);
    }
}
