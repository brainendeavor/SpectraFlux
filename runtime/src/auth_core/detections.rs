//! Lock-free security threat detection counters, bounded alert ring buffer,
//! and unified `SecurityDetectionReport` builder for SpectraFlux.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error_codes::{
    FLUX_SEC_0001, FLUX_SEC_0002, FLUX_SEC_0003, FLUX_SEC_0004, FLUX_SEC_0005, FLUX_SEC_0006,
    FLUX_SEC_0007, FLUX_SEC_0008, FLUX_SEC_0009,
};

const MAX_RECENT_ALERTS: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureCheck {
    pub id: String,
    pub vector_id: String,
    pub status: String, // "pass" | "warn" | "fail"
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorStatus {
    pub vector_id: String,
    pub name: String,
    pub diagnostic_code: String,
    pub status: String, // "ok" | "alert"
    pub total_events: u64,
    pub last_seen_ms: Option<u64>,
    pub mitigation_active: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: String,
    pub vector_id: String,
    pub diagnostic_code: String,
    pub severity: String, // "critical" | "high" | "medium" | "low"
    pub code: String,
    pub message: String,
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityDetectionReport {
    pub service: String,
    pub generated_at_ms: u64,
    pub active_kids: Vec<String>,
    pub revoked_kids: Vec<String>,
    pub posture_checks: Vec<PostureCheck>,
    pub detectors: Vec<DetectorStatus>,
    pub recent_alerts: Vec<SecurityAlert>,
}

#[derive(Default)]
struct CounterSlot {
    total: AtomicU64,
    last_seen_ms: AtomicU64,
}

impl CounterSlot {
    #[inline]
    fn record(&self, now_ms: u64) -> u64 {
        self.last_seen_ms.store(now_ms, Ordering::Relaxed);
        self.total.fetch_add(1, Ordering::Relaxed) + 1
    }

    #[inline]
    fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    #[inline]
    fn last_seen(&self) -> Option<u64> {
        let v = self.last_seen_ms.load(Ordering::Relaxed);
        if v == 0 { None } else { Some(v) }
    }
}

/// Global lock-free security detection registry for SpectraFlux.
pub struct FluxSecurityDetections {
    unattested_gateway_headers: CounterSlot,
    proxy_header_spoof_attempts: CounterSlot,
    authn_rate_limit_hits: CounterSlot,
    authn_account_lockouts: CounterSlot,
    authn_sessions_revoked: CounterSlot,
    authn_refresh_reuse_compromised: CounterSlot,
    authn_csrf_origin_mismatch: CounterSlot,
    authn_forged_jwt_suspected: CounterSlot,
    admin_auth_failures: CounterSlot,
    admin_quarantine_hits: CounterSlot,
    alerts: RwLock<VecDeque<SecurityAlert>>,
}

static GLOBAL_FLUX_DETECTIONS: OnceLock<FluxSecurityDetections> = OnceLock::new();

impl FluxSecurityDetections {
    pub fn new() -> Self {
        Self {
            unattested_gateway_headers: CounterSlot::default(),
            proxy_header_spoof_attempts: CounterSlot::default(),
            authn_rate_limit_hits: CounterSlot::default(),
            authn_account_lockouts: CounterSlot::default(),
            authn_sessions_revoked: CounterSlot::default(),
            authn_refresh_reuse_compromised: CounterSlot::default(),
            authn_csrf_origin_mismatch: CounterSlot::default(),
            authn_forged_jwt_suspected: CounterSlot::default(),
            admin_auth_failures: CounterSlot::default(),
            admin_quarantine_hits: CounterSlot::default(),
            alerts: RwLock::new(VecDeque::with_capacity(MAX_RECENT_ALERTS)),
        }
    }

    pub fn global() -> &'static Self {
        GLOBAL_FLUX_DETECTIONS.get_or_init(Self::new)
    }

    #[inline]
    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn push_alert(
        &self,
        vector_id: &str,
        diagnostic_code: &str,
        severity: &str,
        code: &str,
        message: impl Into<String>,
        metadata: Option<Value>,
        now_ms: u64,
    ) {
        if let Ok(mut guard) = self.alerts.try_write() {
            if guard.len() >= MAX_RECENT_ALERTS {
                guard.pop_front();
            }
            guard.push_back(SecurityAlert {
                id: uuid::Uuid::now_v7().to_string(),
                vector_id: vector_id.to_string(),
                diagnostic_code: diagnostic_code.to_string(),
                severity: severity.to_string(),
                code: code.to_string(),
                message: message.into(),
                timestamp_ms: now_ms,
                metadata,
            });
        }
    }

    pub fn record_unattested_gateway_headers(&self, path: &str, reason: &str) {
        let now = Self::now_ms();
        self.unattested_gateway_headers.record(now);
        self.push_alert(
            "V1",
            FLUX_SEC_0001.code,
            "critical",
            "UNATTESTED_IDENTITY_HEADERS",
            format!("Fluxcell dispatch on {} failed identity header check: {}", path, reason),
            Some(serde_json::json!({ "path": path, "reason": reason })),
            now,
        );
    }

    pub fn record_proxy_header_spoof(&self, header: &str, path: &str) {
        let now = Self::now_ms();
        self.proxy_header_spoof_attempts.record(now);
        self.push_alert(
            "V3",
            FLUX_SEC_0002.code,
            "medium",
            "PROXY_HEADER_SPOOF_ATTEMPT",
            format!(
                "Ignored untrusted {} header on {} (FLUX_TRUST_PROXY_HEADERS=false)",
                header, path
            ),
            Some(serde_json::json!({ "header": header, "path": path })),
            now,
        );
    }

    pub fn record_rate_limit_hit(&self, scope: &str, app_id: &str) {
        let now = Self::now_ms();
        self.authn_rate_limit_hits.record(now);
        self.push_alert(
            "V3",
            FLUX_SEC_0003.code,
            "medium",
            "AUTHN_RATE_LIMIT_HIT",
            format!("Rate limit triggered for scope '{}' (app='{}')", scope, app_id),
            Some(serde_json::json!({ "scope": scope, "app_id": app_id })),
            now,
        );
    }

    pub fn record_account_lockout(&self, app_id: &str) {
        let now = Self::now_ms();
        self.authn_account_lockouts.record(now);
        self.push_alert(
            "V3",
            FLUX_SEC_0004.code,
            "high",
            "AUTHN_ACCOUNT_LOCKOUT",
            format!("Account locked after repeated failed login attempts (app='{}')", app_id),
            Some(serde_json::json!({ "app_id": app_id })),
            now,
        );
    }

    pub fn record_session_revoked(&self) {
        self.authn_sessions_revoked.record(Self::now_ms());
    }

    pub fn record_refresh_reuse_compromised(&self, app_id: &str) {
        let now = Self::now_ms();
        self.authn_refresh_reuse_compromised.record(now);
        self.push_alert(
            "V8",
            FLUX_SEC_0005.code,
            "critical",
            "REFRESH_TOKEN_REUSED",
            format!(
                "Compromised refresh token replay detected; revoked entire session family (app='{}')",
                app_id
            ),
            Some(serde_json::json!({ "app_id": app_id })),
            now,
        );
    }

    pub fn record_csrf_origin_mismatch(&self, path: &str, origin: &str) {
        let now = Self::now_ms();
        self.authn_csrf_origin_mismatch.record(now);
        self.push_alert(
            "V8",
            FLUX_SEC_0006.code,
            "high",
            "CSRF_ORIGIN_MISMATCH",
            format!("Blocked cross-site cookie auth request to {} (Origin='{}')", path, origin),
            Some(serde_json::json!({ "path": path, "origin": origin })),
            now,
        );
    }

    pub fn record_forged_jwt_suspected(&self, app_id: &str, reason: &str) {
        let now = Self::now_ms();
        self.authn_forged_jwt_suspected.record(now);
        self.push_alert(
            "V9",
            FLUX_SEC_0007.code,
            "critical",
            "FORGED_JWT_SUSPECTED",
            format!("Valid-signature JWT failed session/user backing check (app='{}'): {}", app_id, reason),
            Some(serde_json::json!({ "app_id": app_id, "reason": reason })),
            now,
        );
    }

    pub fn record_admin_auth_failure(&self, path: &str) {
        let now = Self::now_ms();
        self.admin_auth_failures.record(now);
        self.push_alert(
            "V10",
            FLUX_SEC_0008.code,
            "high",
            "FLUX_ADMIN_AUTH_FAILURE",
            format!("Unauthorized control-plane request on {}", path),
            Some(serde_json::json!({ "path": path })),
            now,
        );
    }

    pub fn record_admin_quarantine_hit(&self, path: &str) {
        let now = Self::now_ms();
        self.admin_quarantine_hits.record(now);
        self.push_alert(
            "V10",
            FLUX_SEC_0009.code,
            "low",
            "FLUX_ADMIN_QUARANTINE_HIT",
            format!("Request hit quarantined embedded admin UI route {}", path),
            Some(serde_json::json!({ "path": path })),
            now,
        );
    }

    pub fn build_report(
        &self,
        active_kids: Vec<String>,
        revoked_kids: Vec<String>,
        posture_checks: Vec<PostureCheck>,
        attestation_enforced: bool,
    ) -> SecurityDetectionReport {
        let make = |vector_id: &str,
                    name: &str,
                    diagnostic_code: &str,
                    slot: &CounterSlot,
                    mitigation_active: bool,
                    summary: &str| {
            let total = slot.total();
            DetectorStatus {
                vector_id: vector_id.to_string(),
                name: name.to_string(),
                diagnostic_code: diagnostic_code.to_string(),
                status: if total > 0 { "alert".to_string() } else { "ok".to_string() },
                total_events: total,
                last_seen_ms: slot.last_seen(),
                mitigation_active,
                summary: summary.to_string(),
            }
        };

        let detectors = vec![
            make(
                "V1",
                "unattested_gateway_headers",
                FLUX_SEC_0001.code,
                &self.unattested_gateway_headers,
                attestation_enforced,
                "HTTP Fluxcell requests carrying x-user-* without gateway correlation or valid attestation",
            ),
            make(
                "V3",
                "proxy_header_spoof_attempts",
                FLUX_SEC_0002.code,
                &self.proxy_header_spoof_attempts,
                true,
                "Untrusted proxy IP headers ignored when FLUX_TRUST_PROXY_HEADERS=false",
            ),
            make(
                "V3",
                "authn_rate_limit_hits",
                FLUX_SEC_0003.code,
                &self.authn_rate_limit_hits,
                true,
                "AuthN endpoint rate-limit triggers",
            ),
            make(
                "V3",
                "authn_account_lockouts",
                FLUX_SEC_0004.code,
                &self.authn_account_lockouts,
                true,
                "Accounts locked after repeated failed login attempts",
            ),
            make(
                "V4",
                "authn_sessions_revoked",
                FLUX_SEC_0005.code,
                &self.authn_sessions_revoked,
                true,
                "Sessions revoked via logout, logout-all, or password reset",
            ),
            make(
                "V8",
                "authn_refresh_reuse_compromised",
                FLUX_SEC_0005.code,
                &self.authn_refresh_reuse_compromised,
                true,
                "Rotating refresh token replay detected (entire session family revoked)",
            ),
            make(
                "V8",
                "authn_csrf_origin_mismatch",
                FLUX_SEC_0006.code,
                &self.authn_csrf_origin_mismatch,
                true,
                "Cross-site cookie auth requests blocked by Origin/Sec-Fetch-Site guard",
            ),
            make(
                "V9",
                "authn_forged_jwt_suspected",
                FLUX_SEC_0007.code,
                &self.authn_forged_jwt_suspected,
                true,
                "Valid-signature JWTs with unknown session ID or user (possible secret compromise)",
            ),
            make(
                "V10",
                "admin_auth_failures",
                FLUX_SEC_0008.code,
                &self.admin_auth_failures,
                true,
                "Unauthorized Admin/Deployer API requests (401)",
            ),
            make(
                "V10",
                "admin_quarantine_hits",
                FLUX_SEC_0009.code,
                &self.admin_quarantine_hits,
                true,
                "Requests hitting quarantined embedded admin UI routes (404)",
            ),
        ];

        let recent_alerts = self
            .alerts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .rev()
            .cloned()
            .collect();

        SecurityDetectionReport {
            service: "spectraflux".to_string(),
            generated_at_ms: Self::now_ms(),
            active_kids,
            revoked_kids,
            posture_checks,
            detectors,
            recent_alerts,
        }
    }
}

/// Verifies `X-Spectra-Attestation: t=<epoch_s>,v1=<hex_hmac_sha256>` from SpectraGQL (V1).
pub fn verify_edge_attestation(
    secret: &[u8],
    header_val: &str,
    request_id: &str,
    user_id: &str,
    tenant_id: &str,
    roles: &str,
    app_id: &str,
    max_skew_secs: u64,
) -> Result<(), String> {
    let mut ts_opt: Option<u64> = None;
    let mut sig_opt: Option<&str> = None;
    for part in header_val.split(',') {
        let p = part.trim();
        if let Some(t) = p.strip_prefix("t=") {
            ts_opt = t.parse::<u64>().ok();
        } else if let Some(v1) = p.strip_prefix("v1=") {
            sig_opt = Some(v1.trim());
        }
    }
    let ts = ts_opt.ok_or_else(|| "missing or invalid attestation timestamp".to_string())?;
    let sig_hex = sig_opt.ok_or_else(|| "missing attestation v1 signature".to_string())?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if now.abs_diff(ts) > max_skew_secs {
        return Err("attestation timestamp outside allowed skew window".to_string());
    }

    let payload = format!(
        "{}|{}|{}|{}|{}|{}",
        ts, request_id, user_id, tenant_id, roles, app_id
    );
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, payload.as_bytes());
    let mut expected_hex = String::with_capacity(64);
    for b in tag.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut expected_hex, "{:02x}", b);
    }

    if sig_hex.len() != expected_hex.len() {
        return Err("attestation signature length mismatch".to_string());
    }
    let mut diff = 0u8;
    for (a, b) in sig_hex.bytes().zip(expected_hex.bytes()) {
        diff |= a ^ b;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err("attestation signature mismatch".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flux_detections_and_attestation() {
        let det = FluxSecurityDetections::new();
        det.record_refresh_reuse_compromised("example_app");
        det.record_forged_jwt_suspected("example_app", "unknown sid");
        let report = det.build_report(vec!["rsa_1".into()], vec!["rsa_old".into()], vec![], true);
        assert_eq!(report.service, "spectraflux");
        assert_eq!(report.active_kids, vec!["rsa_1"]);
        assert_eq!(report.revoked_kids, vec!["rsa_old"]);
        assert_eq!(report.recent_alerts.len(), 2);
        assert_eq!(report.recent_alerts[0].diagnostic_code, "FLUX-SEC-0007");
        assert_eq!(report.recent_alerts[1].diagnostic_code, "FLUX-SEC-0005");
    }

    #[test]
    fn test_v1_attestation_verify_valid_tampered_and_expired() {
        let secret = b"shared_edge_attestation_secret_32b!";
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let sign = |ts: u64, req_id: &str, uid: &str, tid: &str, roles: &str, app: &str| {
            let payload = format!("{}|{}|{}|{}|{}|{}", ts, req_id, uid, tid, roles, app);
            let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
            let tag = hmac::sign(&key, payload.as_bytes());
            let mut hex_sig = String::with_capacity(64);
            for b in tag.as_ref() {
                use std::fmt::Write;
                let _ = write!(&mut hex_sig, "{:02x}", b);
            }
            format!("t={},v1={}", ts, hex_sig)
        };

        let valid_hdr = sign(now, "req-1", "usr-1", "org-1", "viewer", "app-1");
        assert!(verify_edge_attestation(secret, &valid_hdr, "req-1", "usr-1", "org-1", "viewer", "app-1", 60).is_ok());

        // Tampered roles (privilege escalation viewer -> admin) MUST fail
        assert!(verify_edge_attestation(secret, &valid_hdr, "req-1", "usr-1", "org-1", "admin", "app-1", 60).is_err());

        // Tampered user_id MUST fail
        assert!(verify_edge_attestation(secret, &valid_hdr, "req-1", "usr-2", "org-1", "viewer", "app-1", 60).is_err());

        // Expired timestamp (>60s skew) MUST fail
        let old_hdr = sign(now.saturating_sub(120), "req-1", "usr-1", "org-1", "viewer", "app-1");
        assert!(verify_edge_attestation(secret, &old_hdr, "req-1", "usr-1", "org-1", "viewer", "app-1", 60).is_err());

        // Wrong secret MUST fail
        assert!(verify_edge_attestation(b"wrong_secret", &valid_hdr, "req-1", "usr-1", "org-1", "viewer", "app-1", 60).is_err());

        // Missing/malformed header MUST fail
        assert!(verify_edge_attestation(secret, "", "req-1", "usr-1", "org-1", "viewer", "app-1", 60).is_err());
    }

    #[test]
    fn test_all_flux_sec_0001_to_0009_codes_emitted() {
        let det = FluxSecurityDetections::new();
        det.record_unattested_gateway_headers("/orders", "missing attestation");
        det.record_proxy_header_spoof("x-forwarded-for", "/authn/login");
        det.record_rate_limit_hit("login_ip", "app_a");
        det.record_account_lockout("app_a");
        det.record_refresh_reuse_compromised("app_a");
        det.record_csrf_origin_mismatch("/authn/refresh", "https://evil.example");
        det.record_forged_jwt_suspected("app_a", "unknown sid");
        det.record_admin_auth_failure("/admin/api/v1/config");
        det.record_admin_quarantine_hit("/admin");

        let report = det.build_report(vec![], vec![], vec![], true);
        let codes: Vec<&str> = report.recent_alerts.iter().map(|a| a.diagnostic_code.as_str()).collect();
        for expected in [
            "FLUX-SEC-0001",
            "FLUX-SEC-0002",
            "FLUX-SEC-0003",
            "FLUX-SEC-0004",
            "FLUX-SEC-0005",
            "FLUX-SEC-0006",
            "FLUX-SEC-0007",
            "FLUX-SEC-0008",
            "FLUX-SEC-0009",
        ] {
            assert!(codes.contains(&expected), "Missing diagnostic code {}", expected);
        }
    }
}
