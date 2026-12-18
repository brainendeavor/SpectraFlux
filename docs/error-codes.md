---
title: SpectraFlux Error Codes (FLUX-CFG-*)
description: Configuration, admin/deployer authentication, broker, database, and storage error code reference for SpectraFlux.
service: spectraflux
prefix: FLUX-CFG
canonical_url: https://fullspectra.io/docs/errors
---

# SpectraFlux Error Codes (`FLUX-CFG-*`)

Every configuration and authentication error in `SpectraFlux` carries a unique `FLUX-CFG-*` error code linking directly to its root cause and remedy (also available online at [fullspectra.io/docs/errors](https://fullspectra.io/docs/errors) and offline inside **SpectraConsole → Reference → Error Codes**).

## Quick-Reference Index

| Code | Title | Stage / HTTP |
| :--- | :--- | :--- |
| [`FLUX-CFG-0001`](#flux-cfg-0001) | Admin API Token Required or Invalid | HTTP 401 (Admin API) |
| [`FLUX-CFG-0002`](#flux-cfg-0002) | Deployer Token Required or Invalid | HTTP 401 (Deployer) |
| [`FLUX-CFG-0003`](#flux-cfg-0003) | Deployer Not Enabled | HTTP 503 (Deployer) |
| [`FLUX-CFG-0004`](#flux-cfg-0004) | Chassis Config File Unreadable or Invalid | Startup / Reload |
| [`FLUX-CFG-0005`](#flux-cfg-0005) | Broker Connection Configuration Error | Startup / Queue Consumer |
| [`FLUX-CFG-0006`](#flux-cfg-0006) | PostgreSQL Database Configuration Error | Startup / Migrations |
| [`FLUX-CFG-0007`](#flux-cfg-0007) | Storage Tier Configuration Error | Startup (Storage) |

---

## `FLUX-CFG-0001` — Admin API Token Required or Invalid {#flux-cfg-0001}

- **Stage / Status**: `HTTP 401 (Admin API)`
- **Nature**: An Admin API request (`/admin/api/v1/*`) was rejected because SpectraFlux's admin gate is fail-closed when `FLUX_ADMIN_TOKEN` is unset or when the caller's token does not match.
- **Common Causes**:
  1. `FLUX_ADMIN_TOKEN` is not set on SpectraFlux.
  2. `SpectraConsole` does not have `FLUX_ADMIN_TOKEN` configured (`SC-CFG-0001`) or has a mismatched value (`SC-CFG-0002`).
- **Recommended Remedy**: Set a strong `FLUX_ADMIN_TOKEN` in SpectraFlux's environment and set the exact same value in SpectraConsole's environment.
- **Verification**: Open **SpectraFlux → Queue & Processing** in SpectraConsole and verify overview metrics load.
- **Related**: `SC-CFG-0001`, `SC-CFG-0002`, [`FLUX-CFG-0002`](#flux-cfg-0002)

---

## `FLUX-CFG-0002` — Deployer Token Required or Invalid {#flux-cfg-0002}

- **Stage / Status**: `HTTP 401 (Deployer)`
- **Nature**: A deployer request (`/_flux/deployer/*`) was rejected with `HTTP 401 Unauthorized`.
- **Common Causes**: Missing or mismatched `FLUX_ADMIN_TOKEN` on the caller or CI/CD deployment workflow.
- **Recommended Remedy**: Supply `Authorization: Bearer $FLUX_ADMIN_TOKEN` (or `X-Flux-Admin-Token`) matching SpectraFlux's `FLUX_ADMIN_TOKEN`.
- **Verification**: `GET /_flux/deployer/status` returns HTTP 200 with killswitch states and fluxcell records.
- **Related**: [`FLUX-CFG-0001`](#flux-cfg-0001), [`FLUX-CFG-0003`](#flux-cfg-0003)

---

## `FLUX-CFG-0003` — Deployer Not Enabled {#flux-cfg-0003}

- **Stage / Status**: `HTTP 503 (Deployer)`
- **Nature**: A deployer endpoint (`/_flux/deployer/status`, `/history`, `/upload`, `/activate`) returned `HTTP 503 DEPLOYER_NOT_ENABLED`.
- **Common Causes**: The runtime was started without deployer configuration enabled.
- **Recommended Remedy**: Configure the `[deployer]` section in `spectra-flux.toml` (or `FLUX__DEPLOYER__*` env vars) if dynamic Fluxcell deployment is desired.
- **Verification**: **SpectraFlux → Fluxcells & Deploys** shows Remote Deploy / Dev Upload status instead of 503.

---

## `FLUX-CFG-0004` — Chassis Config File Unreadable or Invalid {#flux-cfg-0004}

- **Stage / Status**: `Startup / Reload`
- **Nature**: `spectra-flux.toml` could not be read or failed TOML deserialization.
- **Common Causes**: Missing volume mount, typo in config path, or malformed TOML syntax.
- **Recommended Remedy**: Validate `spectra-flux.toml` via `POST /admin/api/v1/config/validate` or supply 12-factor `FLUX__*` env vars.
- **Verification**: Inspect **SpectraFlux → Configuration** in SpectraConsole.

---

## `FLUX-CFG-0005` — Broker Connection Configuration Error {#flux-cfg-0005}

- **Stage / Status**: `Startup / Queue Consumer`
- **Nature**: SpectraFlux could not connect to the configured event broker (NATS, Kafka, Redis).
- **Common Causes**: Invalid `FLUX__BROKER__METHOD` or unreachable `FLUX__BROKER__ADDR`.
- **Recommended Remedy**: Verify broker method, host, port, and credentials over the private network.
- **Verification**: Check **SpectraFlux → Live Logs** for clean broker subscription startup.

---

## `FLUX-CFG-0006` — PostgreSQL Database Configuration Error {#flux-cfg-0006}

- **Stage / Status**: `Startup / Migrations`
- **Nature**: SpectraFlux could not connect to PostgreSQL or run embedded migrations.
- **Common Causes**: Missing/malformed `FLUX__DATABASE__URL`, wrong credentials, or unreachable SpectraPG/PostgreSQL host.
- **Recommended Remedy**: Verify `FLUX__DATABASE__URL` (e.g. `postgres://user:pass@spectrapg.railway.internal:6432/dbname`).
- **Verification**: Confirm startup logs report embedded migrations up to date.

---

## `FLUX-CFG-0007` — Storage Tier Configuration Error {#flux-cfg-0007}

- **Stage / Status**: `Startup (Storage)`
- **Nature**: Either `internal-storage` or `fluxcell-storage` failed to open or persist.
- **Common Causes**: Non-existent or read-only `/data` mount for `kevy:///data/fluxcell-storage.kevy`.
- **Recommended Remedy**: Mount a writable persistent volume at `/data` or configure an explicit storage URI.
- **Verification**: Verify SpectraFlux starts cleanly and saga checkpoints persist across restarts.
