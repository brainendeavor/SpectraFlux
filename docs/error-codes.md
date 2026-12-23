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
| [`FLUX-REQ-0001`](#flux-req-0001) | `req` | `error` | `error` | HTTP 404/405 (Router) | Fluxcell Route Not Found or Method Not Allowed |
| [`FLUX-RUN-0001`](#flux-run-0001) | `run` | `error` | `error` | HTTP 500 (WASM Runtime) | Fluxcell WebAssembly Trap or Execution Error |
| [`FLUX-RUN-0002`](#flux-run-0002) | `run` | `error` | `critical` | HTTP 500 (WASM Memory) | Fluxcell Out-of-Memory Limit Exceeded |
| [`FLUX-RUN-0003`](#flux-run-0003) | `run` | `error` | `error` | HTTP 504 (WASM Epoch Timeout) | Fluxcell Execution Timed Out |
| [`FLUX-RUN-0004`](#flux-run-0004) | `run` | `error` | `error` | HTTP 503 (Circuit Breaker) | Fluxcell Circuit Breaker Open |
| [`FLUX-RUN-0005`](#flux-run-0005) | `run` | `error` | `critical` | Broker Consumer (DLQ) | Event Processing Exhausted Retries and Routed to DLQ |
| [`FLUX-ABI-0001`](#flux-abi-0001) | `abi` | `error` | `error` | WASM Hostcall ABI | Hostcall Capability Denied |
| [`FLUX-ABI-0002`](#flux-abi-0002) | `abi` | `error` | `error` | WASM Hostcall ABI | Guest Linear Memory Pointer Out of Bounds |
| [`FLUX-ABI-0003`](#flux-abi-0003) | `abi` | `error` | `error` | WASM Hostcall ABI | Storage or Broker Hostcall Failed |
| [`FLUX-ABI-0004`](#flux-abi-0004) | `abi` | `error` | `error` | WASM Hostcall ABI | Database or Service Hostcall Failed |
| [`FLUX-DEP-0001`](#flux-dep-0001) | `dep` | `error` | `warning` | HTTP 403 (Deployer SSRF/Guard) | Fluxcell Deployment Blocked by SSRF Shield or Lockdown |
| [`FLUX-DEP-0002`](#flux-dep-0002) | `dep` | `error` | `error` | HTTP 400 (Deployer Integrity) | Fluxcell Artifact Integrity or Validation Failed |
| [`FLUX-DEP-0004`](#flux-dep-0004) | `dep` | `error` | `error` | HTTP 400 (Deployer Mount) | Fluxcell Mount Path Reserved or Collision |
| [`FLUX-DEP-0005`](#flux-dep-0005) | `dep` | `error` | `error` | HTTP 400 (Deployer Activation) | Fluxcell Activation or Removal Failed |
| [`FLUX-SEC-0001`](#flux-sec-0001) | `sec` | `error` | `critical` | HTTP Dispatch Security (V1) | Unattested or Missing Gateway Identity Headers |
| [`FLUX-SEC-0002`](#flux-sec-0002) | `sec` | `alert` | `warning` | AuthN Security Detection (V3) | Untrusted Proxy IP Header Spoof Attempt Ignored |
| [`FLUX-SEC-0003`](#flux-sec-0003) | `sec` | `alert` | `warning` | AuthN Security Detection (V3) | AuthN Rate Limit Triggered |
| [`FLUX-SEC-0004`](#flux-sec-0004) | `sec` | `alert` | `error` | AuthN Security Detection (V3) | AuthN Account Lockout Triggered |
| [`FLUX-SEC-0005`](#flux-sec-0005) | `sec` | `alert` | `critical` | AuthN Security Detection (V8) | Compromised Refresh Token Reuse Detected |
| [`FLUX-SEC-0006`](#flux-sec-0006) | `sec` | `error` | `error` | AuthN Security Detection (V8) | Cross-Site Cookie Auth CSRF Rejected |
| [`FLUX-SEC-0007`](#flux-sec-0007) | `sec` | `alert` | `critical` | AuthN Security Detection (V9) | Forged JWT Suspected (Unknown Session ID) |
| [`FLUX-SEC-0008`](#flux-sec-0008) | `sec` | `alert` | `error` | Control-Plane Security Detection (V10) | Unauthorized Control-Plane Admin or Deployer Request |
| [`FLUX-SEC-0009`](#flux-sec-0009) | `sec` | `alert` | `info` | Control-Plane Security Detection (V10) | Quarantined Embedded Admin UI Hit |
| [`FLUX-ALT-0001`](#flux-alt-0001) | `alt` | `alert` | `critical` | Runtime Alert (Circuit Breaker) | Fluxcell Circuit Breaker Tripped Open |
| [`FLUX-ALT-0002`](#flux-alt-0002) | `alt` | `alert` | `critical` | Broker Alert (DLQ) | Event Routed to Dead-Letter Queue (DLQ) |
| [`FLUX-ALT-0003`](#flux-alt-0003) | `alt` | `alert` | `warning` | Service Health Alert | Downstream Service Health Degraded or Unhealthy |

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

---

<a id="flux-req-0001"></a>

### `FLUX-REQ-0001` — Fluxcell Route Not Found or Method Not Allowed

- **Domain:** `req` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 404` | **Stage:** HTTP 404/405 (Router)
- **Permalink:** https://fullspectra.io/x/err/FLUX-REQ-0001

**Nature:** No mounted Fluxcell matched the incoming HTTP path or HTTP method.

**Common Causes:**
- Fluxcell is still in Staged state and has not been activated.
- Mount path typo or unsupported HTTP method.

**Remediation:**
- Inspect active routes via GET /admin/api/v1/overview or GET /_flux/deployer/status.
- Activate staged Fluxcells via POST /_flux/deployer/activate.

**Verification:** Retry the HTTP request against the mounted path and confirm HTTP 200.

**Related:** [`FLUX-DEP-0004`](https://fullspectra.io/x/err/FLUX-DEP-0004), [`FLUX-DEP-0005`](https://fullspectra.io/x/err/FLUX-DEP-0005)

---

<a id="flux-run-0001"></a>

### `FLUX-RUN-0001` — Fluxcell WebAssembly Trap or Execution Error

- **Domain:** `run` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 500` | **Stage:** HTTP 500 (WASM Runtime)
- **Permalink:** https://fullspectra.io/x/err/FLUX-RUN-0001

**Nature:** A Fluxcell guest raised a WebAssembly runtime trap, returned invalid JSON, or failed instantiation.

**Common Causes:**
- Unchecked panic, unreachable instruction, or integer divide-by-zero in the Fluxcell WASM binary.
- Guest returned malformed UTF-8 or invalid JSON output.

**Remediation:**
- Inspect GET /admin/api/v1/traces/<trace_id> to see the failing step and hostcall spans.
- Fix the guest panic or JSON serialization bug, rebuild the .wasm artifact, and redeploy.

**Verification:** Replay the request and verify GET /admin/api/v1/traces/<trace_id> reports status='completed'.

**Related:** [`FLUX-RUN-0002`](https://fullspectra.io/x/err/FLUX-RUN-0002), [`FLUX-RUN-0003`](https://fullspectra.io/x/err/FLUX-RUN-0003), [`FLUX-RUN-0004`](https://fullspectra.io/x/err/FLUX-RUN-0004)

---

<a id="flux-run-0002"></a>

### `FLUX-RUN-0002` — Fluxcell Out-of-Memory Limit Exceeded

- **Domain:** `run` | **Kind:** `error` | **Severity:** `critical` | **Retryable:** `false` | **HTTP Status:** `HTTP 500` | **Stage:** HTTP 500 (WASM Memory)
- **Permalink:** https://fullspectra.io/x/err/FLUX-RUN-0002

**Nature:** The Fluxcell WASM guest attempted to grow linear memory beyond its configured Wasmtime StoreLimits ceiling.

**Common Causes:**
- Unbounded buffer allocation or large JSON deserialization inside the WASM guest.

**Remediation:**
- Profile guest memory usage and stream or paginate large datasets.
- Increase memory limits in the execution profile if the workload legitimately needs more linear memory.

**Verification:** Re-run the workload and confirm no OOM trap occurs.

**Related:** [`FLUX-RUN-0001`](https://fullspectra.io/x/err/FLUX-RUN-0001)

---

<a id="flux-run-0003"></a>

### `FLUX-RUN-0003` — Fluxcell Execution Timed Out

- **Domain:** `run` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `true` | **HTTP Status:** `HTTP 504` | **Stage:** HTTP 504 (WASM Epoch Timeout)
- **Permalink:** https://fullspectra.io/x/err/FLUX-RUN-0003

**Nature:** The Fluxcell exceeded its configured Wasmtime epoch deadline and was interrupted by the host.

**Common Causes:**
- A slow downstream PostgreSQL query or HTTP service call stalled past the epoch deadline.
- An infinite loop or CPU-bound computation inside the WASM guest.

**Remediation:**
- Inspect GET /admin/api/v1/traces/<trace_id> to identify the slowest hostcall span.
- Check SpectraPG slow queries or pool saturation for the same trace_id.
- Increase execution_timeout_ms in the Fluxcell profile if legitimately long-running.

**Verification:** Re-run the operation and confirm it completes within the configured deadline.

**Related:** [`FLUX-RUN-0004`](https://fullspectra.io/x/err/FLUX-RUN-0004), [`FLUX-ABI-0004`](https://fullspectra.io/x/err/FLUX-ABI-0004)

---

<a id="flux-run-0004"></a>

### `FLUX-RUN-0004` — Fluxcell Circuit Breaker Open

- **Domain:** `run` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `true` | **HTTP Status:** `HTTP 503` | **Stage:** HTTP 503 (Circuit Breaker)
- **Permalink:** https://fullspectra.io/x/err/FLUX-RUN-0004

**Nature:** SpectraFlux short-circuited execution because consecutive failures tripped the Fluxcell's circuit breaker open.

**Common Causes:**
- Repeated WASM traps, timeouts, or downstream database/service errors tripped the circuit breaker.

**Remediation:**
- Inspect recent failed traces for this Fluxcell to fix the underlying cause.
- Allow the half-open probe to succeed or redeploy a fixed Fluxcell version.

**Verification:** Confirm circuit breaker transitions back to Closed and requests return HTTP 200.

**Related:** [`FLUX-RUN-0001`](https://fullspectra.io/x/err/FLUX-RUN-0001), [`FLUX-RUN-0003`](https://fullspectra.io/x/err/FLUX-RUN-0003)

---

<a id="flux-run-0005"></a>

### `FLUX-RUN-0005` — Event Processing Exhausted Retries and Routed to DLQ

- **Domain:** `run` | **Kind:** `error` | **Severity:** `critical` | **Retryable:** `false` | **HTTP Status:** `N/A` | **Stage:** Broker Consumer (DLQ)
- **Permalink:** https://fullspectra.io/x/err/FLUX-RUN-0005

**Nature:** A queued broker event failed processing across all retry attempts (or explicitly requested dead-lettering) and was published to the dead-letter queue.

**Common Causes:**
- Poison message payload, schema mismatch, or persistent downstream failure exceeding max_retries.

**Remediation:**
- Inspect the causal trace using the DLQ envelope's traceId.
- Fix the root cause and replay the event from the DLQ topic.

**Verification:** Confirm replayed event completes with status='completed' in /admin/api/v1/traces.

**Related:** [`FLUX-RUN-0001`](https://fullspectra.io/x/err/FLUX-RUN-0001), [`FLUX-RUN-0003`](https://fullspectra.io/x/err/FLUX-RUN-0003)

---

<a id="flux-abi-0001"></a>

### `FLUX-ABI-0001` — Hostcall Capability Denied

- **Domain:** `abi` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `N/A` | **Stage:** WASM Hostcall ABI
- **Permalink:** https://fullspectra.io/x/err/FLUX-ABI-0001

**Nature:** A Fluxcell guest invoked a host ABI function (kv_store, checkpoint, host_db, host_broker, host_service, host_mailer) without the required capability granted.

**Common Causes:**
- Fluxcell attempted an undeclared hostcall outside its least-privilege sandbox.

**Remediation:**
- Grant the required capability in the Fluxcell's configuration if legitimate, or remove the hostcall.

**Verification:** Inspect host_calls in GET /admin/api/v1/traces/<trace_id> and confirm status='ok'.

**Related:** [`FLUX-ABI-0002`](https://fullspectra.io/x/err/FLUX-ABI-0002), [`FLUX-ABI-0003`](https://fullspectra.io/x/err/FLUX-ABI-0003)

---

<a id="flux-abi-0002"></a>

### `FLUX-ABI-0002` — Guest Linear Memory Pointer Out of Bounds

- **Domain:** `abi` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `N/A` | **Stage:** WASM Hostcall ABI
- **Permalink:** https://fullspectra.io/x/err/FLUX-ABI-0002

**Nature:** A Fluxcell guest passed an invalid or out-of-bounds (ptr, len) slice to a host ABI function.

**Common Causes:**
- Corrupted pointer/length packing or mismatched guest SDK ABI.

**Remediation:**
- Rebuild the Fluxcell against the matching SpectraFlux guest SDK.

**Verification:** Confirm hostcall spans succeed without memory bounds errors.

**Related:** [`FLUX-ABI-0001`](https://fullspectra.io/x/err/FLUX-ABI-0001), [`FLUX-RUN-0001`](https://fullspectra.io/x/err/FLUX-RUN-0001)

---

<a id="flux-abi-0003"></a>

### `FLUX-ABI-0003` — Storage or Broker Hostcall Failed

- **Domain:** `abi` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `true` | **HTTP Status:** `N/A` | **Stage:** WASM Hostcall ABI
- **Permalink:** https://fullspectra.io/x/err/FLUX-ABI-0003

**Nature:** A hostcall to kv_store, checkpoint, host_redis, or host_broker failed due to a backing storage or broker I/O error.

**Common Causes:**
- Storage tier unavailable, disk full, or broker publish error.

**Remediation:**
- Check SpectraFlux logs and storage/broker health.
- Ensure /data volume is writable and has free space.

**Verification:** Confirm host_calls in /admin/api/v1/traces/<trace_id> return status='ok'.

**Related:** [`FLUX-CFG-0005`](https://fullspectra.io/x/err/FLUX-CFG-0005), [`FLUX-CFG-0007`](https://fullspectra.io/x/err/FLUX-CFG-0007)

---

<a id="flux-abi-0004"></a>

### `FLUX-ABI-0004` — Database or Service Hostcall Failed

- **Domain:** `abi` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `true` | **HTTP Status:** `N/A` | **Stage:** WASM Hostcall ABI
- **Permalink:** https://fullspectra.io/x/err/FLUX-ABI-0004

**Nature:** A host_db, host_service, or host_mailer hostcall returned an error from PostgreSQL or a downstream HTTP service.

**Common Causes:**
- SQL constraint/syntax error, PostgreSQL connection failure, or downstream HTTP 4xx/5xx.

**Remediation:**
- Open the causal trace in SpectraConsole to inspect the correlated SpectraPG query or downstream service error.

**Verification:** Confirm the hostcall succeeds and returns expected rows/payload.

**Related:** [`FLUX-CFG-0006`](https://fullspectra.io/x/err/FLUX-CFG-0006), [`FLUX-RUN-0003`](https://fullspectra.io/x/err/FLUX-RUN-0003)

---

<a id="flux-dep-0001"></a>

### `FLUX-DEP-0001` — Fluxcell Deployment Blocked by SSRF Shield or Lockdown

- **Domain:** `dep` | **Kind:** `error` | **Severity:** `warning` | **Retryable:** `false` | **HTTP Status:** `HTTP 403` | **Stage:** HTTP 403 (Deployer SSRF/Guard)
- **Permalink:** https://fullspectra.io/x/err/FLUX-DEP-0001

**Nature:** The deployer rejected a remote artifact URL or upload because it violated the SSRF allowlist/private-IP shield or the deployment killswitch is locked down.

**Common Causes:**
- Artifact URL uses http://, an unallowlisted host, or resolves to loopback/RFC1918/metadata IP (169.254.169.254).
- Emergency deployment lockdown killswitch is active.

**Remediation:**
- Publish the .wasm artifact to an HTTPS allowlisted host (e.g. GitHub Releases, S3, R2).
- Verify killswitch state via GET /_flux/deployer/status.

**Verification:** Re-submit deployment from an allowlisted HTTPS URL and confirm it stages cleanly.

**Related:** [`FLUX-CFG-0002`](https://fullspectra.io/x/err/FLUX-CFG-0002), [`FLUX-CFG-0003`](https://fullspectra.io/x/err/FLUX-CFG-0003)

---

<a id="flux-dep-0002"></a>

### `FLUX-DEP-0002` — Fluxcell Artifact Integrity or Validation Failed

- **Domain:** `dep` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 400` | **Stage:** HTTP 400 (Deployer Integrity)
- **Permalink:** https://fullspectra.io/x/err/FLUX-DEP-0002

**Nature:** The uploaded or fetched .wasm artifact failed SHA-256 verification, WASM magic header inspection, Wasmtime compilation, or payload validation.

**Common Causes:**
- SHA-256 checksum mismatch between manifest and binary.
- Corrupted upload, non-WASM file, or incompatible Wasmtime module.

**Remediation:**
- Recompute sha256sum on the compiled .wasm binary and retry the upload/deploy.

**Verification:** Confirm POST /_flux/deployer/upload returns HTTP 201 Created.

**Related:** [`FLUX-DEP-0001`](https://fullspectra.io/x/err/FLUX-DEP-0001), [`FLUX-DEP-0004`](https://fullspectra.io/x/err/FLUX-DEP-0004)

---

<a id="flux-dep-0004"></a>

### `FLUX-DEP-0004` — Fluxcell Mount Path Reserved or Collision

- **Domain:** `dep` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 400` | **Stage:** HTTP 400 (Deployer Mount)
- **Permalink:** https://fullspectra.io/x/err/FLUX-DEP-0004

**Nature:** The requested HTTP mount path conflicts with a reserved SpectraFlux control-plane prefix or an already mounted Fluxcell.

**Common Causes:**
- Attempting to mount a Fluxcell over /admin/* or /_flux/*.
- Two Fluxcells claiming the same HTTP route prefix.

**Remediation:**
- Assign a distinct mount_path and re-stage/activate the Fluxcell.

**Verification:** Confirm GET /_flux/deployer/status shows the Fluxcell mounted cleanly.

**Related:** [`FLUX-REQ-0001`](https://fullspectra.io/x/err/FLUX-REQ-0001), [`FLUX-DEP-0005`](https://fullspectra.io/x/err/FLUX-DEP-0005)

---

<a id="flux-dep-0005"></a>

### `FLUX-DEP-0005` — Fluxcell Activation or Removal Failed

- **Domain:** `dep` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 400` | **Stage:** HTTP 400 (Deployer Activation)
- **Permalink:** https://fullspectra.io/x/err/FLUX-DEP-0005

**Nature:** Activating or removing a staged Fluxcell failed due to a missing record, SHA-256 mismatch, or runtime swap error.

**Common Causes:**
- Requested Fluxcell name or SHA-256 is not present in the deployer registry.

**Remediation:**
- List staged Fluxcells via GET /_flux/deployer/status and pass the exact name and sha256 to POST /_flux/deployer/activate.

**Verification:** Confirm GET /_flux/deployer/status shows status='Active'.

**Related:** [`FLUX-DEP-0002`](https://fullspectra.io/x/err/FLUX-DEP-0002), [`FLUX-DEP-0004`](https://fullspectra.io/x/err/FLUX-DEP-0004)

---

<a id="flux-sec-0001"></a>

### `FLUX-SEC-0001` — Unattested or Missing Gateway Identity Headers

- **Domain:** `sec` | **Kind:** `error` | **Severity:** `critical` | **Retryable:** `false` | **HTTP Status:** `HTTP 403` | **Stage:** HTTP Dispatch Security (V1)
- **Permalink:** https://fullspectra.io/x/err/FLUX-SEC-0001

**Nature:** An HTTP Fluxcell dispatch carried x-user-id, x-tenant-id, or x-user-roles without a valid X-Spectra-Attestation HMAC signature (when FLUX_REQUIRE_ATTESTATION=true) or without x-spectra-request-id.

**Common Causes:**
- A caller bypassed SpectraGQL and sent forged x-user-* headers directly to SpectraFlux.
- SPECTRA_ATTESTATION_SECRET is mismatched or unset on SpectraGQL while FLUX_REQUIRE_ATTESTATION=true.

**Remediation:**
- Verify SpectraFlux has zero public ingress.
- Confirm SPECTRA_ATTESTATION_SECRET matches between SpectraGQL and SpectraFlux and [upstreams.spectra_flux.access] attestation = true.

**Verification:** Route a request through SpectraGQL and confirm HTTP 200 without FLUX-SEC-0001 alerts.

**Related:** [`FLUX-CFG-0001`](https://fullspectra.io/x/err/FLUX-CFG-0001)

---

<a id="flux-sec-0002"></a>

### `FLUX-SEC-0002` — Untrusted Proxy IP Header Spoof Attempt Ignored

- **Domain:** `sec` | **Kind:** `alert` | **Severity:** `warning` | **Retryable:** `false` | **HTTP Status:** `N/A` | **Stage:** AuthN Security Detection (V3)
- **Permalink:** https://fullspectra.io/x/err/FLUX-SEC-0002

**Nature:** An authn request carried CF-Connecting-IP, X-Real-IP, or X-Forwarded-For while FLUX_TRUST_PROXY_HEADERS=false; SpectraFlux ignored the untrusted header and fell back to x-spectra-peer-ip.

**Common Causes:**
- An attacker attempted to rotate spoofed X-Forwarded-For headers to bypass authn IP rate limits.

**Remediation:**
- Inspect proxy_header_spoof_attempts in GET /admin/api/v1/security/detections.
- If deployed behind a trusted edge proxy that overwrites X-Forwarded-For, set FLUX_TRUST_PROXY_HEADERS=true.

**Verification:** Confirm authn rate limits hold under rotating X-Forwarded-For headers.

**Related:** [`FLUX-SEC-0003`](https://fullspectra.io/x/err/FLUX-SEC-0003), [`FLUX-SEC-0004`](https://fullspectra.io/x/err/FLUX-SEC-0004)

---

<a id="flux-sec-0003"></a>

### `FLUX-SEC-0003` — AuthN Rate Limit Triggered

- **Domain:** `sec` | **Kind:** `alert` | **Severity:** `warning` | **Retryable:** `true` | **HTTP Status:** `HTTP 429` | **Stage:** AuthN Security Detection (V3)
- **Permalink:** https://fullspectra.io/x/err/FLUX-SEC-0003

**Nature:** A client exceeded the configured IP or email rate limit on an /authn endpoint (login, register, password reset, or magic-link).

**Common Causes:**
- Brute-force login or OTP/email-bombing attempt against /authn.
- A shared NAT gateway exceeded default per-IP rate limits.

**Remediation:**
- Inspect recent alerts in GET /admin/api/v1/security/detections to identify targeted scopes and app_ids.

**Verification:** Confirm authn_rate_limit_hits returns to baseline after blocking abusive sources.

**Related:** [`FLUX-SEC-0002`](https://fullspectra.io/x/err/FLUX-SEC-0002), [`FLUX-SEC-0004`](https://fullspectra.io/x/err/FLUX-SEC-0004)

---

<a id="flux-sec-0004"></a>

### `FLUX-SEC-0004` — AuthN Account Lockout Triggered

- **Domain:** `sec` | **Kind:** `alert` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 423` | **Stage:** AuthN Security Detection (V3)
- **Permalink:** https://fullspectra.io/x/err/FLUX-SEC-0004

**Nature:** A user account in auth_users exceeded max_failed_logins and was temporarily locked.

**Common Causes:**
- Repeated invalid password attempts against an account.

**Remediation:**
- Verify FLUX_TRUST_PROXY_HEADERS is properly configured so IP rate limits throttle attackers before lockout.

**Verification:** Confirm lockout counts stabilize and legitimate users can authenticate after lockout_duration_secs.

**Related:** [`FLUX-SEC-0002`](https://fullspectra.io/x/err/FLUX-SEC-0002), [`FLUX-SEC-0003`](https://fullspectra.io/x/err/FLUX-SEC-0003)

---

<a id="flux-sec-0005"></a>

### `FLUX-SEC-0005` — Compromised Refresh Token Reuse Detected

- **Domain:** `sec` | **Kind:** `alert` | **Severity:** `critical` | **Retryable:** `false` | **HTTP Status:** `HTTP 401` | **Stage:** AuthN Security Detection (V8)
- **Permalink:** https://fullspectra.io/x/err/FLUX-SEC-0005

**Nature:** A previously rotated refresh token was replayed at POST /authn/refresh. SpectraFlux immediately revoked the entire session family.

**Common Causes:**
- An attacker stole a refresh token and raced the legitimate client on POST /authn/refresh.
- A buggy client retried an already-rotated refresh token.

**Remediation:**
- Verify [auth] delivery_mode = 'cookie' with cookie_same_site = 'Strict' to keep refresh tokens out of localStorage.
- Audit client frontend code for XSS or concurrent un-serialized refresh calls.

**Verification:** Confirm the revoked session family returns 401 and the user establishes a clean new session.

**Related:** [`FLUX-SEC-0006`](https://fullspectra.io/x/err/FLUX-SEC-0006)

---

<a id="flux-sec-0006"></a>

### `FLUX-SEC-0006` — Cross-Site Cookie Auth CSRF Rejected

- **Domain:** `sec` | **Kind:** `error` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 403` | **Stage:** AuthN Security Detection (V8)
- **Permalink:** https://fullspectra.io/x/err/FLUX-SEC-0006

**Nature:** SpectraFlux rejected a cookie-authenticated POST /authn/refresh request carrying Sec-Fetch-Site: cross-site.

**Common Causes:**
- A cross-site page attempted a CSRF refresh attack against /authn/refresh.

**Remediation:**
- Keep cookie_same_site = 'Strict' and verify CORS/origin policies on SpectraGQL.

**Verification:** Confirm cross-site refresh attempts return HTTP 403 CSRF_ORIGIN_DENIED.

**Related:** [`FLUX-SEC-0005`](https://fullspectra.io/x/err/FLUX-SEC-0005)

---

<a id="flux-sec-0007"></a>

### `FLUX-SEC-0007` — Forged JWT Suspected (Unknown Session ID)

- **Domain:** `sec` | **Kind:** `alert` | **Severity:** `critical` | **Retryable:** `false` | **HTTP Status:** `N/A` | **Stage:** AuthN Security Detection (V9)
- **Permalink:** https://fullspectra.io/x/err/FLUX-SEC-0007

**Nature:** A JWT with a valid cryptographic signature referenced a session ID (sid) that does not exist in internal-storage, indicating a possible signing-key or HS256 secret compromise.

**Common Causes:**
- An attacker compromised the HS256 secret or asymmetric private key and forged a JWT with a fabricated sid.
- internal-storage was wiped/restarted while previously minted access JWTs were still within their TTL.

**Remediation:**
- Rotate compromised signing keys immediately and trigger POST /admin/api/v1/security/jwks/refresh on SpectraGQL.
- Prefer asymmetric RS256/EdDSA over shared HS256 secrets.

**Verification:** Confirm no further FLUX-SEC-0007 alerts occur after key rotation.

**Related:** [`FLUX-SEC-0005`](https://fullspectra.io/x/err/FLUX-SEC-0005)

---

<a id="flux-sec-0008"></a>

### `FLUX-SEC-0008` — Unauthorized Control-Plane Admin or Deployer Request

- **Domain:** `sec` | **Kind:** `alert` | **Severity:** `error` | **Retryable:** `false` | **HTTP Status:** `HTTP 401` | **Stage:** Control-Plane Security Detection (V10)
- **Permalink:** https://fullspectra.io/x/err/FLUX-SEC-0008

**Nature:** SpectraFlux rejected an Admin API or Deployer request due to a missing or invalid FLUX_ADMIN_TOKEN.

**Common Causes:**
- SpectraConsole or CI/CD sent a missing or rotated FLUX_ADMIN_TOKEN.
- An unauthorized caller probed /admin/api/v1/* or /_flux/deployer/*.

**Remediation:**
- Align FLUX_ADMIN_TOKEN across SpectraFlux and SpectraConsole.

**Verification:** Confirm admin_auth_failures stops incrementing in GET /admin/api/v1/security/detections.

**Related:** [`FLUX-CFG-0001`](https://fullspectra.io/x/err/FLUX-CFG-0001), [`FLUX-CFG-0002`](https://fullspectra.io/x/err/FLUX-CFG-0002)

---

<a id="flux-sec-0009"></a>

### `FLUX-SEC-0009` — Quarantined Embedded Admin UI Hit

- **Domain:** `sec` | **Kind:** `alert` | **Severity:** `info` | **Retryable:** `false` | **HTTP Status:** `HTTP 404` | **Stage:** Control-Plane Security Detection (V10)
- **Permalink:** https://fullspectra.io/x/err/FLUX-SEC-0009

**Nature:** A request hit /admin or /dashboard while admin.enable_ui = false and was rejected with HTTP 404 UI_DISABLED.

**Common Causes:**
- An operator or scanner navigated directly to the quarantined embedded UI.

**Remediation:**
- Direct operators to SpectraConsole instead of individual appliance admin ports.

**Verification:** Confirm admin_quarantine_hits remains low and admin port is not publicly exposed.

**Related:** [`FLUX-SEC-0008`](https://fullspectra.io/x/err/FLUX-SEC-0008)

---

<a id="flux-alt-0001"></a>

### `FLUX-ALT-0001` — Fluxcell Circuit Breaker Tripped Open

- **Domain:** `alt` | **Kind:** `alert` | **Severity:** `critical` | **Retryable:** `true` | **HTTP Status:** `N/A` | **Stage:** Runtime Alert (Circuit Breaker)
- **Permalink:** https://fullspectra.io/x/err/FLUX-ALT-0001

**Nature:** A Fluxcell or downstream service circuit breaker transitioned to Open after exceeding its consecutive failure threshold.

**Common Causes:**
- Consecutive WASM traps, epoch timeouts, or downstream HTTP 5xx responses.

**Remediation:**
- Check GET /admin/api/v1/traces and GET /admin/api/v1/services/health in SpectraConsole.
- Resolve the root cause so the half-open probe restores Closed state.

**Verification:** Confirm circuit breaker state returns to Closed.

**Related:** [`FLUX-RUN-0004`](https://fullspectra.io/x/err/FLUX-RUN-0004), [`FLUX-ALT-0003`](https://fullspectra.io/x/err/FLUX-ALT-0003)

---

<a id="flux-alt-0002"></a>

### `FLUX-ALT-0002` — Event Routed to Dead-Letter Queue (DLQ)

- **Domain:** `alt` | **Kind:** `alert` | **Severity:** `critical` | **Retryable:** `false` | **HTTP Status:** `N/A` | **Stage:** Broker Alert (DLQ)
- **Permalink:** https://fullspectra.io/x/err/FLUX-ALT-0002

**Nature:** A queued event was routed to the DLQ topic after exhausting retries or explicit guest dead-lettering.

**Common Causes:**
- Persistent processing failure or unrecoverable payload error.

**Remediation:**
- Open the traceId in SpectraConsole -> Causal Traces to inspect the failing step and hostcall spans.

**Verification:** Confirm DLQ rate drops to zero after deploying the fix.

**Related:** [`FLUX-RUN-0005`](https://fullspectra.io/x/err/FLUX-RUN-0005), [`GQL-ALT-0002`](https://fullspectra.io/x/err/GQL-ALT-0002)

---

<a id="flux-alt-0003"></a>

### `FLUX-ALT-0003` — Downstream Service Health Degraded or Unhealthy

- **Domain:** `alt` | **Kind:** `alert` | **Severity:** `warning` | **Retryable:** `true` | **HTTP Status:** `N/A` | **Stage:** Service Health Alert
- **Permalink:** https://fullspectra.io/x/err/FLUX-ALT-0003

**Nature:** A configured downstream service in SpectraFlux's service registry failed its health probe or reported degraded latency/status.

**Common Causes:**
- Downstream microservice is down, returning 5xx, or failing TLS verification.

**Remediation:**
- Check downstream service availability and TLS configuration in SpectraConsole -> Service Registry.

**Verification:** Confirm GET /admin/api/v1/services/health reports status='healthy'.

**Related:** [`FLUX-ALT-0001`](https://fullspectra.io/x/err/FLUX-ALT-0001), [`FLUX-ABI-0004`](https://fullspectra.io/x/err/FLUX-ABI-0004)

