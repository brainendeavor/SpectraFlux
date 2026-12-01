# SpectraFlux Embedded Admin Console & Observability

SpectraFlux includes an embedded, high-performance administrative console and observability dashboard accessible directly at `http://localhost:8081/admin`.

---

## 1. Features Overview

The console runs out-of-band and introduces zero overhead into the WebAssembly execution hot path:

* **Execution Profiles Dashboard:** Real-time percentile latency graphs (p50, p95, p99), memory allocations, and execution fuel metrics.
* **1GB Profile Allotment:** High-capacity ring buffer for capturing high-volume trace points without disk exhaustion.
* **Sanitized Configuration Viewer:** Inspect active runtime settings, broker subjects, and database connection pools with sensitive credentials automatically redacted.
* **Live Log Stream:** Direct out-of-band streaming of chassis host logs and guest telemetry rollups.
* **Mounted Routes Matrix:** Real-time visibility into all staged and active Fluxcells and their mounted radix tree endpoints.

---

## 2. Execution Profiles & Metric Tracking

The dashboard continuously tracks guest execution metrics:

| Metric | Description | Unit |
| :--- | :--- | :--- |
| **p50 Latency** | Median guest execution duration | Microseconds ($\mu\text{s}$) |
| **p95 Latency** | 95th percentile execution tail latency | Milliseconds ($\text{ms}$) |
| **p99 Latency** | 99th percentile worst-case execution spike | Milliseconds ($\text{ms}$) |
| **Fuel Consumed** | Computational instructions consumed per invocation | Instructions |
| **Memory Footprint** | Active linear memory pages utilized by Wasmtime instance | Megabytes ($\text{MB}$) |
| **Pool Saturation** | Percentage of pre-allocated instance slots currently occupied | Percentage ($\%$) |

---

## 3. Admin Authentication & Sanitized Config Inspector (`/admin/api/v1/config`)

### Admin Token Protection
Sensitive control-plane endpoints (`GET/POST /admin/api/v1/config`, `POST /admin/api/v1/config/reload`, and `POST /admin/api/v1/security/lockdown`) enforce constant-time token verification against `FLUX_ADMIN_TOKEN` (falling back to `FLUX_DEPLOY_TOKEN`). Pass the token via `Authorization: Bearer <token>`, `x-flux-admin-token`, `x-admin-token`, or `x-deploy-token`.

> [!WARNING]
> If neither `FLUX_ADMIN_TOKEN` nor `FLUX_DEPLOY_TOKEN` is set, SpectraFlux logs a warning and permits local dev access. **Always set `FLUX_ADMIN_TOKEN` in production.**

### Security Redaction Invariant
Before returning the active TOML configuration from `GET /admin/api/v1/config`, SpectraFlux redacts sensitive keys (`password`, `secret`, `token`, `api_key`, `smtp_pass`) and embedded database/Redis URL passwords (`***[REDACTED]`).

---

## 4. REST Observability & Control Plane Endpoints

In addition to the visual web UI, all metrics and control-plane endpoints are exposed via JSON REST APIs:

| Endpoint | Method | Auth Required | Description |
| :--- | :--- | :---: | :--- |
| `/admin` / `/dashboard` | `GET` | No | Single-page embedded admin console (HTML/JS) |
| `/admin/api/v1/overview` | `GET` | No | Chassis overview, active cells, routes, and sanitized summary |
| `/admin/api/v1/config` | `GET` | **Yes** (`FLUX_ADMIN_TOKEN`) | Sanitized runtime configuration with redacted TOML preview |
| `/admin/api/v1/config` | `POST` | **Yes** (`FLUX_ADMIN_TOKEN`) | Validate, persist, and hot-reload runtime configuration |
| `/admin/api/v1/config/reload` | `POST` | **Yes** (`FLUX_ADMIN_TOKEN`) | Reload configuration from disk |
| `/admin/api/v1/config/validate` | `POST` | No | Dry-run TOML config validation |
| `/admin/api/v1/security/lockdown` | `POST` | **Yes** (`FLUX_ADMIN_TOKEN`) | Emergency deployer lockdown (flips atomic killswitches) |
| `/admin/api/v1/traces` | `GET` | No | Recent domain and HTTP trace events (`/traces/:id` for single) |
| `/admin/api/v1/logs` | `GET` | No | Tail of internal ring buffer logs |
| `/admin/api/v1/services/health` | `GET` | No | Outbound service health probe status |
| `/healthz` | `GET` | No | Instant HTTP 200 liveness probe |
| `/readyz` | `GET` | No | Chassis readiness verification |
| `/metrics` | `GET` | No | Prometheus metrics endpoint |

---

## 5. Keyboard Navigation & Shortcuts

The console supports rapid keyboard shortcuts:
- `1` - `5`: Switch between Dashboard tabs (Overview, Cells, Profiles, Config, Logs).
- `r`: Force immediate refresh of metrics and route tables.
- `?`: Toggle help drawer and shortcut reference.
