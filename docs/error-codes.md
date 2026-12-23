<!-- GENERATED FROM ../diagnostics/catalog.toml — DO NOT EDIT BY HAND -->
# SpectraFlux Diagnostic & Error Code Reference

Canonical diagnostic catalog (`spectra.diagnostic-catalog/v1`) for **SpectraFlux** (`FLUX-*`). Every code has an immutable permalink under `https://fullspectra.io/x/err/<CODE>`.

## Quick-Reference Index

| Code | Domain | Kind | Severity | Stage | Title |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`FLUX-CFG-0001`](#flux-cfg-0001) | `cfg` | `error` | `error` | HTTP 401 (Admin API) | Admin API Token Required or Invalid |
| [`FLUX-CFG-0002`](#flux-cfg-0002) | `cfg` | `error` | `error` | HTTP 401 (Deployer) | Deployer Token Required or Invalid |
| [`FLUX-CFG-0003`](#flux-cfg-0003) | `cfg` | `error` | `error` | HTTP 503 (Deployer) | Deployer Not Enabled |
| [`FLUX-CFG-0004`](#flux-cfg-0004) | `cfg` | `error` | `critical` | Startup / Reload | Chassis Config File Unreadable or Invalid |
| [`FLUX-CFG-0005`](#flux-cfg-0005) | `cfg` | `error` | `error` | Startup / Queue Consumer | Broker Connection Configuration Error |
| [`FLUX-CFG-0006`](#flux-cfg-0006) | `cfg` | `error` | `error` | Startup / Migrations | PostgreSQL Database Configuration Error |
| [`FLUX-CFG-0007`](#flux-cfg-0007) | `cfg` | `error` | `critical` | Startup (Storage) | Storage Tier Configuration Error |

---

<a id="flux-cfg-0001"></a>

### `FLUX-CFG-0001` — Admin API Token Required or Invalid

- **Domain:** `cfg` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 401` | **Stage:** HTTP 401 (Admin API)
- **Permalink:** https://fullspectra.io/x/err/FLUX-CFG-0001

**Nature:** SpectraFlux rejected a request to /admin/api/v1/* with HTTP 401 Unauthorized. SpectraFlux's admin gate is fail-closed when FLUX_ADMIN_TOKEN is unset or mismatched.

**Common Causes:**
- FLUX_ADMIN_TOKEN is not set on SpectraFlux.
- SpectraConsole is missing FLUX_ADMIN_TOKEN (SC-CFG-0001) or has a mismatched value (SC-CFG-0002).

**Remediation:**
- Set FLUX_ADMIN_TOKEN on SpectraFlux and set the exact same FLUX_ADMIN_TOKEN on SpectraConsole, then restart both.

**Verification:** Open SpectraFlux -> Queue & Processing in SpectraConsole and verify overview metrics load.

**Related:** [`SC-CFG-0001`](https://fullspectra.io/x/err/SC-CFG-0001), [`SC-CFG-0002`](https://fullspectra.io/x/err/SC-CFG-0002), [`FLUX-CFG-0002`](https://fullspectra.io/x/err/FLUX-CFG-0002)

---

<a id="flux-cfg-0002"></a>

### `FLUX-CFG-0002` — Deployer Token Required or Invalid

- **Domain:** `cfg` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 401` | **Stage:** HTTP 401 (Deployer)
- **Permalink:** https://fullspectra.io/x/err/FLUX-CFG-0002

**Nature:** A request to /_flux/deployer/* was rejected with HTTP 401 Unauthorized.

**Common Causes:**
- Missing or mismatched FLUX_ADMIN_TOKEN on the deployment client or SpectraConsole.

**Remediation:**
- Supply Authorization: Bearer $FLUX_ADMIN_TOKEN (or X-Flux-Admin-Token) matching SpectraFlux's FLUX_ADMIN_TOKEN.

**Verification:** GET /_flux/deployer/status returns HTTP 200 with killswitch and fluxcell records.

**Related:** [`FLUX-CFG-0001`](https://fullspectra.io/x/err/FLUX-CFG-0001), [`FLUX-CFG-0003`](https://fullspectra.io/x/err/FLUX-CFG-0003)

---

<a id="flux-cfg-0003"></a>

### `FLUX-CFG-0003` — Deployer Not Enabled

- **Domain:** `cfg` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 503` | **Stage:** HTTP 503 (Deployer)
- **Permalink:** https://fullspectra.io/x/err/FLUX-CFG-0003

**Nature:** A /_flux/deployer/* endpoint returned HTTP 503 DEPLOYER_NOT_ENABLED because dynamic Fluxcell deployment is disabled.

**Common Causes:**
- Runtime was started without [deployer] configuration enabled.

**Remediation:**
- Enable [deployer] in spectra-flux.toml (or FLUX__DEPLOYER__* env vars) if dynamic uploads are required.

**Verification:** SpectraFlux -> Fluxcells & Deploys shows Remote Deploy / Dev Upload status instead of 503.

**Related:** [`FLUX-CFG-0002`](https://fullspectra.io/x/err/FLUX-CFG-0002)

---

<a id="flux-cfg-0004"></a>

### `FLUX-CFG-0004` — Chassis Config File Unreadable or Invalid

- **Domain:** `cfg` | **Kind:** `error` | **Severity:** `critical` | **Retryable:** `false` | **HTTP Status:** `HTTP 400` | **Stage:** Startup / Reload
- **Permalink:** https://fullspectra.io/x/err/FLUX-CFG-0004

**Nature:** spectra-flux.toml could not be read or failed TOML deserialization.

**Common Causes:**
- Missing volume mount, bad path, or TOML syntax error.

**Remediation:**
- Validate via POST /admin/api/v1/config/validate or supply 12-factor FLUX__* environment variables.

**Verification:** Inspect SpectraFlux -> Configuration in SpectraConsole.

---

<a id="flux-cfg-0005"></a>

### `FLUX-CFG-0005` — Broker Connection Configuration Error

- **Domain:** `cfg` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `true` | **HTTP Status:** `N/A` | **Stage:** Startup / Queue Consumer
- **Permalink:** https://fullspectra.io/x/err/FLUX-CFG-0005

**Nature:** SpectraFlux could not connect to the configured event broker (NATS, Kafka, or Redis).

**Common Causes:**
- Invalid FLUX__BROKER__METHOD or unreachable FLUX__BROKER__ADDR.

**Remediation:**
- Verify FLUX__BROKER__METHOD and FLUX__BROKER__ADDR match your broker service on the private network.

**Verification:** Check SpectraFlux -> Live Logs for clean broker subscription startup.

---

<a id="flux-cfg-0006"></a>

### `FLUX-CFG-0006` — PostgreSQL Database Configuration Error

- **Domain:** `cfg` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `true` | **HTTP Status:** `N/A` | **Stage:** Startup / Migrations
- **Permalink:** https://fullspectra.io/x/err/FLUX-CFG-0006

**Nature:** SpectraFlux could not connect to PostgreSQL or apply embedded compile-time migrations.

**Common Causes:**
- Missing/malformed FLUX__DATABASE__URL, bad credentials, or unreachable SpectraPG/PostgreSQL host.

**Remediation:**
- Verify FLUX__DATABASE__URL (e.g. postgres://user:pass@spectrapg.railway.internal:6432/app).

**Verification:** Confirm startup logs report embedded migrations up to date.

---

<a id="flux-cfg-0007"></a>

### `FLUX-CFG-0007` — Storage Tier Configuration Error

- **Domain:** `cfg` | **Kind:** `error` | **Severity:** `critical` | **Retryable:** `false` | **HTTP Status:** `N/A` | **Stage:** Startup (Storage)
- **Permalink:** https://fullspectra.io/x/err/FLUX-CFG-0007

**Nature:** internal-storage or fluxcell-storage failed to initialize or open its backing file.

**Common Causes:**
- Read-only or missing /data directory for kevy:///data/fluxcell-storage.kevy.

**Remediation:**
- Mount a writable persistent volume at /data or configure an explicit storage URI.

**Verification:** Verify SpectraFlux starts cleanly and saga checkpoints persist across restarts.

