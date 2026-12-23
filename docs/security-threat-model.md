# SpectraFlux Chassis & AuthN Security Threat Model & Detection Guide

This document details the attack vectors, implemented mitigations, diagnostic codes (`FLUX-SEC-0001..0009`), and live detection mechanisms specific to **`SpectraFlux`** and its built-in `authn` / `magic-link` Fluxcells. For the cross-ecosystem master threat model, see `SpectraConsole/docs/security-threat-model.md`.

---

## 1. Live Detection & Control Endpoints

* **`GET /admin/api/v1/security/detections`** *(requires `FLUX_ADMIN_TOKEN`)* — Returns the unified `SecurityDetectionReport` with static posture checks (`FLUX-POSTURE-01..05`), lock-free `AtomicU64` detector counters tagged with `FLUX-SEC-*` diagnostic codes, signing key IDs (`active_kids` / `revoked_kids`), and up to 200 recent security alerts.
* **`POST /admin/api/v1/security/lockdown`** — Engages emergency deployer killswitches.

---

## 2. SpectraFlux Attack Surface & Diagnostic Code Matrix

| Vector | Diagnostic Code | Attack | Overall Threat | Ease | Mitigation Effectiveness | Breach Severity | Detection Feasibility | Live Detector |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **V1** | `FLUX-SEC-0001` | Direct Fluxcell HTTP Header Spoofing (`x-user-*`) | **Critical** *(if exposed)* / **Low** *(private + attested)* | **Trivial** if Flux port public | **Complete** (private mesh + `FLUX_REQUIRE_ATTESTATION=true` HMAC verification) | **Catastrophic** | **High** | `unattested_gateway_headers` |
| **V3** | `FLUX-SEC-0002`, `FLUX-SEC-0003`, `FLUX-SEC-0004` | `authn` Rate-Limit Bypass & Account Lockout DoS (`X-Forwarded-For`) | **High** | **Trivial** if proxy headers trusted blindly | **Complete** (`FLUX_TRUST_PROXY_HEADERS=false` default; uses `x-spectra-peer-ip`) | **Medium–High** | **Very High** | `proxy_header_spoof_attempts`, `authn_rate_limit_hits`, `authn_account_lockouts` |
| **V4** | `FLUX-SEC-0005` | Stolen Access JWT Persistence Window | **Medium** | **Moderate** | **Partial** (short `access_ttl_secs = 900`; avoid `magic-link` 24h TTL for sensitive apps) | **Medium–High** | **Moderate–High** | `authn_sessions_revoked` |
| **V7** | `SC-SEC-0002` *(cross)* | Compromised `auth_signing_keys` Key Rotation Delay | **Medium** | **Hard** | **High** (mark key `revoked` in `auth_signing_keys` + flush `SpectraGQL` JWKS via `SpectraConsole`) | **Critical** | **High** | `revoked_kids` cross-checked in `SpectraConsole` |
| **V8** | `FLUX-SEC-0005`, `FLUX-SEC-0006` | Refresh Token Theft (XSS) vs. Cookie CSRF | **Medium** | **Moderate** | **High** (rotating refresh reuse family revocation + `delivery_mode = "cookie"` + `Sec-Fetch-Site: cross-site` block) | **High** | **Very High** *(theft)* / **Moderate** *(CSRF)* | `authn_refresh_reuse_compromised` (`CRITICAL`), `authn_csrf_origin_mismatch` |
| **V9** | `FLUX-SEC-0007` | Shared Global `HS256` Secret Compromise | **High** *(HS256)* | **Moderate** | **Complete** (asymmetric per-app `RS256`/`EdDSA` signing keys) | **Critical** | **High** *(forged use)* | `authn_forged_jwt_suspected` (`CRITICAL`) + `FLUX-POSTURE-03` |
| **V10** | `FLUX-SEC-0008`, `FLUX-SEC-0009` | Control-Plane Admin / Deployer Abuse | **High** | **Hard** (strictly fail-closed) | **Complete** (strictly fail-closed `FLUX_ADMIN_TOKEN` + `admin.enable_ui = false`) | **Catastrophic** | **Very High** | `admin_auth_failures`, `admin_quarantine_hits` |
