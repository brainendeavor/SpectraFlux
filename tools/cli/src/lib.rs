use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Parser, Debug, Clone)]
#[command(name = "fluxcell", author = "SpectraGQL Team", version = "0.1.0", about = "Developer CLI for scaffolding, building, and deploying SpectraGQL Fluxcells")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Scaffold a new Fluxcell project from a template
    New {
        /// Name of the new Fluxcell (e.g. order-auditor, invoice-mailer)
        name: String,
        /// Target directory path (defaults to ./<name>)
        #[arg(short, long)]
        path: Option<PathBuf>,
        /// Target language: 'rust' (default) or 'typescript' / 'ts'
        #[arg(short, long, default_value = "rust")]
        lang: String,
        /// Starter template: 'minimal' (default) or 'mailer'
        #[arg(short, long, default_value = "minimal")]
        template: String,
    },
    /// Initialize the current directory as a new Fluxcell
    Init {
        /// Name of the fluxcell (defaults to current directory name)
        #[arg(short, long)]
        name: Option<String>,
        /// Target language: 'rust' (default) or 'typescript' / 'ts'
        #[arg(short, long, default_value = "rust")]
        lang: String,
        /// Starter template: 'minimal' (default) or 'mailer'
        #[arg(short, long, default_value = "minimal")]
        template: String,
    },
    /// Compile the Fluxcell to wasm32-wasip1 and compute its cryptographic SHA-256 digest
    Build {
        /// Project directory path (defaults to current directory)
        #[arg(short, long)]
        path: Option<PathBuf>,
        /// Build in release mode
        #[arg(long, default_value_t = true)]
        release: bool,
    },
    /// Deploy the Fluxcell to a SpectraGQL gateway or SpectraFlux appliance
    Deploy {
        /// Gateway GraphQL endpoint
        #[arg(short, long, default_value = "http://127.0.0.1:8000", env = "SPECTRA_GATEWAY_URL")]
        gateway: String,
        /// Downstream chassis endpoint (used for direct dev uploads)
        #[arg(short, long, default_value = "http://127.0.0.1:8081", env = "SPECTRA_FLUX_URL")]
        flux_url: String,
        /// Deployment authentication token (or env SPECTRA_DEPLOY_TOKEN)
        #[arg(short, long, env = "SPECTRA_DEPLOY_TOKEN")]
        token: Option<String>,
        /// Target HTTP mount path in the gateway (e.g. /api/invoices)
        #[arg(short, long)]
        mount: Option<String>,
        /// Name of the fluxcell (inferred from Cargo.toml if omitted)
        #[arg(short, long)]
        name: Option<String>,
        /// Remote HTTPS artifact URL (e.g. GitHub Releases, S3, R2)
        #[arg(long)]
        artifact_url: Option<String>,
        /// Expected SHA-256 hash (computed automatically if local build exists)
        #[arg(long)]
        sha256: Option<String>,
        /// Directly upload local compiled .wasm file to the downstream chassis (Dev mode)
        #[arg(long)]
        dev_upload: bool,
        /// Automatically activate the fluxcell after staging
        #[arg(long, default_value_t = false)]
        activate: bool,
    },
    /// Inspect running and staged fluxcells on the gateway
    Status {
        /// Downstream chassis or gateway status endpoint
        #[arg(short, long, default_value = "http://127.0.0.1:8081", env = "SPECTRA_FLUX_URL")]
        endpoint: String,
    },
    /// Trigger emergency lockdown, disabling all deployment ingress cluster-wide
    Lockdown {
        /// Downstream chassis endpoint
        #[arg(short, long, default_value = "http://127.0.0.1:8081", env = "SPECTRA_FLUX_URL")]
        endpoint: String,
    },
    /// Validate fluxcell event subscriptions against a SpectraGQL AsyncAPI 3.0 contract
    #[command(name = "validate", alias = "validate-contract")]
    Validate {
        /// Project directory path (defaults to current directory)
        #[arg(short, long)]
        path: Option<PathBuf>,
        /// Gateway base origin URL to fetch /admin/api/v1/asyncapi.json from
        #[arg(short, long, default_value = "http://127.0.0.1:8000", env = "SPECTRA_GATEWAY_URL")]
        gateway: String,
        /// Path to local AsyncAPI 3.0 JSON specification file (overrides gateway URL)
        #[arg(short, long)]
        contract: Option<PathBuf>,
        /// Explicit topic(s) to validate (can be specified multiple times; if omitted, inferred from project code)
        #[arg(short, long)]
        topic: Vec<String>,
        /// Optional sample event JSON payload to validate against contract schema
        #[arg(long)]
        payload: Option<PathBuf>,
        /// Fail if any subscriptions have no matching channel in contract
        #[arg(long, default_value_t = true)]
        strict: bool,
        /// Output validation results as JSON (useful for CI/CD pipelines)
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

// Canonical Rust Seed Files (Single Source of Truth)
pub const RUST_SEED_CARGO_TOML: &str = include_str!("../../../seeds/rust/Cargo.toml");
pub const RUST_SEED_BUILD_RS: &str = include_str!("../../../seeds/rust/build.rs");
pub const RUST_SEED_BUILD_SH: &str = include_str!("../../../seeds/rust/build.sh");
pub const RUST_SEED_LIB_RS: &str = include_str!("../../../seeds/rust/src/lib.rs");
pub const RUST_SEED_WIT: &str = include_str!("../../../seeds/rust/wit/fluxcell.wit");
pub const RUST_SEED_GITIGNORE: &str = include_str!("../../../seeds/rust/.gitignore");
pub const RUST_MAILER_LIB_RS: &str = include_str!("../../../examples/rust/mailer/src/lib.rs");

// Canonical TypeScript Seed Files (Single Source of Truth)
pub const TS_SEED_PACKAGE_JSON: &str = include_str!("../../../seeds/typescript/package.json");
pub const TS_SEED_ASCONFIG_JSON: &str = include_str!("../../../seeds/typescript/asconfig.json");
pub const TS_SEED_TSCONFIG_JSON: &str = include_str!("../../../seeds/typescript/tsconfig.json");
pub const TS_SEED_BUILD_SH: &str = include_str!("../../../seeds/typescript/build.sh");
pub const TS_SEED_INDEX_TS: &str = include_str!("../../../seeds/typescript/assembly/index.ts");
pub const TS_SEED_README_MD: &str = include_str!("../../../seeds/typescript/README.md");
pub const TS_SEED_GITIGNORE: &str = include_str!("../../../seeds/typescript/.gitignore");

pub async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::New { name, path, lang, template } => {
            let target_dir = path.unwrap_or_else(|| PathBuf::from(&name));
            scaffold_fluxcell(&name, &target_dir, &template, &lang)?;
        }
        Commands::Init { name, lang, template } => {
            let current_dir = std::env::current_dir()?;
            let resolved_name = name.unwrap_or_else(|| {
                current_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("my-fluxcell")
                    .to_string()
            });
            scaffold_fluxcell(&resolved_name, &current_dir, &template, &lang)?;
        }
        Commands::Build { path, release } => {
            run_build(path.as_deref(), release)?;
        }
        Commands::Deploy {
            gateway,
            flux_url,
            token,
            mount,
            name,
            artifact_url,
            sha256,
            dev_upload,
            activate,
        } => {
            run_deploy(
                &gateway,
                &flux_url,
                token.as_deref(),
                mount.as_deref(),
                name.as_deref(),
                artifact_url.as_deref(),
                sha256.as_deref(),
                dev_upload,
                activate,
            )
            .await?;
        }
        Commands::Status { endpoint } => {
            query_status(&endpoint).await?;
        }
        Commands::Lockdown { endpoint } => {
            trigger_lockdown(&endpoint).await?;
        }
        Commands::Validate {
            path,
            gateway,
            contract,
            topic,
            payload,
            strict,
            json,
        } => {
            run_validate(
                path.as_deref(),
                &gateway,
                contract.as_deref(),
                &topic,
                payload.as_deref(),
                strict,
                json,
            )
            .await?;
        }
    }

    Ok(())
}

pub fn scaffold_fluxcell(name: &str, target_dir: &Path, template: &str, lang: &str) -> Result<()> {
    if lang.eq_ignore_ascii_case("ts") || lang.eq_ignore_ascii_case("typescript") {
        scaffold_ts_fluxcell(name, target_dir, template)
    } else {
        scaffold_rust_fluxcell(name, target_dir, template)
    }
}

pub fn scaffold_rust_fluxcell(name: &str, target_dir: &Path, template: &str) -> Result<()> {
    println!("-> Scaffolding new Rust Fluxcell '{name}' from canonical seed at {}...", target_dir.display());

    fs::create_dir_all(target_dir.join("src"))?;
    fs::create_dir_all(target_dir.join("wit"))?;
    fs::create_dir_all(target_dir.join(".github/workflows"))?;

    let cargo_toml = RUST_SEED_CARGO_TOML
        .replace("name = \"fluxcell-seed-rs\"", &format!("name = \"{name}\""))
        .replace(
            "description = \"Canonical barebones Rust starter seed for SpectraFlux WebAssembly Fluxcells\"",
            &format!("description = \"{name} WebAssembly Fluxcell for SpectraFlux\""),
        );
    fs::write(target_dir.join("Cargo.toml"), cargo_toml)?;

    fs::write(target_dir.join("build.rs"), RUST_SEED_BUILD_RS)?;
    fs::write(target_dir.join("build.sh"), RUST_SEED_BUILD_SH)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(target_dir.join("build.sh"), fs::Permissions::from_mode(0o755));
    }

    fs::write(target_dir.join("wit/fluxcell.wit"), RUST_SEED_WIT)?;
    fs::write(target_dir.join(".gitignore"), RUST_SEED_GITIGNORE)?;

    let workflow = format!(
r#"name: Release Fluxcell Wasm

on:
  push:
    tags:
      - 'v*'

jobs:
  build-release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with:
          targets: wasm32-wasip1
      - name: Build WASM
        run: |
          cargo build --target wasm32-wasip1 --release
          WASM_FILE=$(find target/wasm32-wasip1/release -maxdepth 1 -name "*.wasm" ! -name "*.*.wasm" | head -n 1)
          cp "$WASM_FILE" "{name}.wasm"
          sha256sum "{name}.wasm" > "{name}.wasm.sha256"
      - name: Create GitHub Release
        uses: softprops/action-gh-release@v2
        with:
          files: |
            {name}.wasm
            {name}.wasm.sha256
"#);
    fs::write(target_dir.join(".github/workflows/release.yml"), workflow)?;

    let lib_rs = if template == "mailer" || template == "invoice-mailer" {
        RUST_MAILER_LIB_RS.to_string()
    } else {
        RUST_SEED_LIB_RS.to_string()
    };
    fs::write(target_dir.join("src/lib.rs"), lib_rs)?;

    println!("✓ Successfully created Rust Fluxcell '{name}'!");
    println!("\nNext steps:");
    println!("  cd {}", target_dir.display());
    println!("  fluxcell build");
    println!("  fluxcell deploy --dev-upload");

    Ok(())
}

pub fn scaffold_ts_fluxcell(name: &str, target_dir: &Path, _template: &str) -> Result<()> {
    println!("-> Scaffolding new TypeScript Fluxcell '{name}' from canonical seed at {}...", target_dir.display());

    fs::create_dir_all(target_dir.join("assembly"))?;
    fs::create_dir_all(target_dir.join("wit"))?;

    let pkg_json = TS_SEED_PACKAGE_JSON
        .replace("\"name\": \"fluxcell-seed-ts\"", &format!("\"name\": \"{name}\""))
        .replace(
            "\"description\": \"Canonical barebones TypeScript starter seed for SpectraFlux WebAssembly Fluxcells\"",
            &format!("\"description\": \"{name} WebAssembly Fluxcell for SpectraFlux\""),
        );
    fs::write(target_dir.join("package.json"), pkg_json)?;

    fs::write(target_dir.join("asconfig.json"), TS_SEED_ASCONFIG_JSON)?;
    fs::write(target_dir.join("tsconfig.json"), TS_SEED_TSCONFIG_JSON)?;
    fs::write(target_dir.join("build.sh"), TS_SEED_BUILD_SH)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(target_dir.join("build.sh"), fs::Permissions::from_mode(0o755));
    }

    fs::write(target_dir.join("wit/fluxcell.wit"), RUST_SEED_WIT)?;
    fs::write(target_dir.join(".gitignore"), TS_SEED_GITIGNORE)?;
    fs::write(target_dir.join("assembly/index.ts"), TS_SEED_INDEX_TS)?;
    fs::write(target_dir.join("README.md"), TS_SEED_README_MD)?;

    println!("✓ Successfully created TypeScript Fluxcell '{name}'!");
    println!("\nNext steps:");
    println!("  cd {}", target_dir.display());
    println!("  bun install        # or npm install");
    println!("  bun run build      # or npm run build");
    println!("  bun test           # or npm test");
    println!("  bun run deploy --dev-upload");

    Ok(())
}

pub fn run_build(project_dir: Option<&Path>, release: bool) -> Result<PathBuf> {
    let base_dir = project_dir.unwrap_or_else(|| Path::new("."));
    println!("-> Compiling Fluxcell at {} to wasm32-wasip1...", base_dir.display());

    let mut args = vec!["build", "--target", "wasm32-wasip1"];
    if release {
        args.push("--release");
    }

    let manifest_path = base_dir.join("Cargo.toml");
    let manifest_str = manifest_path.to_string_lossy().to_string();
    if manifest_path.exists() {
        args.push("--manifest-path");
        args.push(&manifest_str);
    }

    let status = Command::new("cargo")
        .args(&args)
        .status()
        .context("Failed to invoke cargo build. Ensure Rust and cargo are installed.")?;

    if !status.success() {
        bail!("Compilation failed.");
    }

    let profile = if release { "release" } else { "debug" };
    let base_target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| base_dir.join("target"));
    let target_dir = base_target.join("wasm32-wasip1").join(profile);

    let mut wasm_file = None;
    if let Ok(entries) = fs::read_dir(&target_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("wasm") {
                wasm_file = Some(p);
                break;
            }
        }
    }

    let wasm_path = wasm_file.ok_or_else(|| {
        anyhow::anyhow!("No .wasm file found in {}", target_dir.display())
    })?;

    let bytes = fs::read(&wasm_path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let hash = hex::encode(hasher.finalize());

    let size_kb = bytes.len() as f64 / 1024.0;
    println!("✓ Built: {} ({:.2} KB)", wasm_path.display(), size_kb);
    println!("✓ SHA-256: {}", hash);

    Ok(wasm_path)
}

pub async fn run_deploy(
    gateway: &str,
    flux_url: &str,
    token: Option<&str>,
    mount: Option<&str>,
    name: Option<&str>,
    artifact_url: Option<&str>,
    sha256: Option<&str>,
    dev_upload: bool,
    activate: bool,
) -> Result<()> {
    let client = reqwest::Client::new();

    // Infer crate name from Cargo.toml if not passed
    let cell_name = if let Some(n) = name {
        n.to_string()
    } else if Path::new("Cargo.toml").exists() {
        let content = fs::read_to_string("Cargo.toml")?;
        content
            .lines()
            .find(|line| line.starts_with("name ="))
            .and_then(|l| l.split('=').nth(1))
            .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
            .unwrap_or_else(|| "fluxcell-app".to_string())
    } else {
        "fluxcell-app".to_string()
    };

    let mount_path = mount.unwrap_or("/");

    if dev_upload {
        println!("-> Direct Dev Upload: Uploading local .wasm to {flux_url}...");
        let wasm_path = run_build(None, true)?;
        let bytes = fs::read(&wasm_path)?;

        let url = format!(
            "{}/_flux/deployer/upload?name={}&mount_path={}&auto_activate={}",
            flux_url.trim_end_matches('/'),
            cell_name,
            mount_path,
            activate
        );

        let mut req = client.post(&url).body(bytes);
        if let Some(t) = token {
            req = req.header("Authorization", format!("Bearer {t}"));
        }

        let resp = req.send().await.context("Failed to connect to SpectraFlux chassis")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();

        if status.is_success() {
            println!("✓ Successfully uploaded '{cell_name}'! Response: {text}");
        } else {
            bail!("Dev upload rejected (HTTP {status}): {text}");
        }
        return Ok(());
    }

    let remote_url = artifact_url.ok_or_else(|| {
        anyhow::anyhow!("Missing --artifact-url (or pass --dev-upload for local development). Example: --artifact-url https://github.com/my-org/cell/releases/download/v1.0.0/cell.wasm")
    })?;

    let hash = if let Some(h) = sha256 {
        h.to_string()
    } else if let Ok(wasm_path) = run_build(None, true) {
        let bytes = fs::read(wasm_path)?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        hex::encode(hasher.finalize())
    } else {
        bail!("Missing --sha256 checksum for remote artifact.");
    };

    println!("-> Submitting Mode B deployFluxcell mutation to {gateway}/graphql...");
    let mutation = format!(
        r#"mutation {{ deployFluxcell(input: {{ name: "{}", artifactUrl: "{}", sha256: "{}", mountPath: "{}", autoActivate: {} }}) {{ commandId status hlc }} }}"#,
        cell_name, remote_url, hash, mount_path, activate
    );

    let mut req = client
        .post(format!("{}/graphql", gateway.trim_end_matches('/')))
        .json(&serde_json::json!({ "query": mutation }));

    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }

    let resp = req.send().await.context("Failed to connect to SpectraGQL gateway")?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.context("Failed to parse GraphQL response")?;

    if !status.is_success() || body.get("errors").is_some() {
        bail!("Deployment mutation rejected (HTTP {status}): {body:#}");
    }

    println!("✓ Receipt Received:");
    println!("{:#}", body["data"]["deployFluxcell"]);

    if !activate {
        println!("\nCell is STAGED. To activate, approve in SpectraHub Admin UI or run:");
        println!("  fluxcell deploy --name {cell_name} --artifact-url {remote_url} --activate");
    }

    Ok(())
}

pub async fn query_status(endpoint: &str) -> Result<()> {
    println!("-> Querying status from {endpoint}...");
    let client = reqwest::Client::new();
    let url = format!("{}/_flux/deployer/status", endpoint.trim_end_matches('/'));

    let resp = client.get(&url).send().await.context("Failed to connect to status endpoint")?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.context("Failed to parse status JSON")?;

    if !status.is_success() {
        bail!("Status request failed (HTTP {status}): {body:#}");
    }

    println!("─────────────────────────────────────────────────────────────");
    println!("  SPECTRAFLUX STATUS & GOVERNANCE");
    println!("─────────────────────────────────────────────────────────────");
    if let Some(guard) = body.get("guard") {
        println!("  Killswitch (External Deploy): {}", guard["external_deploy_enabled"]);
        println!("  Killswitch (Dev Upload):      {}", guard["dev_upload_enabled"]);
    }

    println!("\n  ACTIVE FLUXCELLS:");
    if let Some(active) = body.get("active_fluxcells").and_then(|a| a.as_array()) {
        if active.is_empty() {
            println!("    (None)");
        } else {
            for cell in active {
                println!(
                    "    • {} v{} (Mount: {})",
                    cell["name"].as_str().unwrap_or(""),
                    cell["version"].as_str().unwrap_or(""),
                    cell["mount_path"].as_str().unwrap_or("")
                );
            }
        }
    }

    println!("\n  STAGED PENDING APPROVAL:");
    if let Some(staged) = body.get("staged_fluxcells").and_then(|s| s.as_array()) {
        if staged.is_empty() {
            println!("    (None)");
        } else {
            for cell in staged {
                println!(
                    "    • {} v{} (SHA: {})",
                    cell["name"].as_str().unwrap_or(""),
                    cell["version"].as_str().unwrap_or(""),
                    cell["sha256"].as_str().unwrap_or("")
                );
            }
        }
    }
    println!("─────────────────────────────────────────────────────────────");

    Ok(())
}

pub async fn trigger_lockdown(endpoint: &str) -> Result<()> {
    println!("🚨 TRIGGERING EMERGENCY LOCKDOWN on {endpoint}...");
    let client = reqwest::Client::new();
    let url = format!("{}/admin/api/v1/security/lockdown", endpoint.trim_end_matches('/'));

    let resp = client.post(&url).send().await.context("Failed to contact lockdown endpoint")?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.context("Failed to parse response")?;

    if status.is_success() {
        println!("🛑 LOCKDOWN SUCCESSFUL: All deployment ingress has been instantly terminated.");
        println!("{:#}", body);
    } else {
        bail!("Lockdown request failed (HTTP {status}): {body:#}");
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationReport {
    pub contract_title: String,
    pub contract_version: String,
    pub asyncapi_version: String,
    pub source: String,
    pub total_channels: usize,
    pub matched_subscriptions: Vec<MatchedSubscription>,
    pub available_unmapped_channels: Vec<String>,
    pub drift_unmatched_subscriptions: Vec<String>,
    pub passed: bool,
    pub payload_result: Option<PayloadValidationResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatchedSubscription {
    pub subscription: String,
    pub channel_address: String,
    pub operations: Vec<String>,
    pub content_type: String,
    pub cloudevents_conformant: bool,
    pub message_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PayloadValidationResult {
    pub is_cloudevent: bool,
    pub specversion: Option<String>,
    pub id: Option<String>,
    pub event_type: Option<String>,
    pub source: Option<String>,
    pub hlc: Option<String>,
    pub valid: bool,
    pub details: String,
}

pub fn topic_matches(pattern: &str, target: &str) -> bool {
    if pattern == target || pattern == "*" || pattern == ">" || pattern == "#" {
        return true;
    }

    let p_tokens: Vec<&str> = pattern.split('.').collect();
    let t_tokens: Vec<&str> = target.split('.').collect();

    let mut p_idx = 0;
    let mut t_idx = 0;

    while p_idx < p_tokens.len() && t_idx < t_tokens.len() {
        let p = p_tokens[p_idx];
        let t = t_tokens[t_idx];

        if p == ">" || p == "#" {
            return true;
        }

        if p == "*" || p == "+" || p == t {
            p_idx += 1;
            t_idx += 1;
        } else {
            return false;
        }
    }

    if p_idx < p_tokens.len() && (p_tokens[p_idx] == ">" || p_tokens[p_idx] == "#") {
        return true;
    }

    p_idx == p_tokens.len() && t_idx == t_tokens.len()
}

pub fn extract_subscriptions_from_rust_src(source: &str) -> Vec<String> {
    let mut subs = Vec::new();
    if let Some(sub_idx) = source.find("subscriptions") {
        let remainder = &source[sub_idx..];
        if let Some(brace_start) = remainder.find('{') {
            let inner = &remainder[brace_start + 1..];
            if let Some(brace_end) = inner.find('}') {
                let block = &inner[..brace_end];
                let mut in_quote = false;
                let mut current = String::new();
                for c in block.chars() {
                    if c == '"' {
                        if in_quote {
                            if !current.is_empty() {
                                subs.push(current.clone());
                                current.clear();
                            }
                            in_quote = false;
                        } else {
                            in_quote = true;
                        }
                    } else if in_quote {
                        current.push(c);
                    }
                }
            }
        }
    }
    subs
}

pub fn extract_subscriptions_from_ts_src(source: &str) -> Vec<String> {
    let mut subs = Vec::new();
    if let Some(sub_idx) = source.find("subscriptions") {
        let remainder = &source[sub_idx..];
        if let Some(brace_start) = remainder.find('{') {
            let inner = &remainder[brace_start + 1..];
            if let Some(brace_end) = inner.find('}') {
                let block = &inner[..brace_end];
                let mut in_quote = None;
                let mut current = String::new();
                for c in block.chars() {
                    match in_quote {
                        Some(q) if c == q => {
                            if !current.is_empty() {
                                subs.push(current.clone());
                                current.clear();
                            }
                            in_quote = None;
                        }
                        None if c == '"' || c == '\'' => {
                            in_quote = Some(c);
                        }
                        Some(_) => {
                            current.push(c);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    subs
}

pub fn extract_subscriptions_from_dir(project_dir: &Path) -> Vec<String> {
    let mut subs = Vec::new();

    let rust_lib = project_dir.join("src/lib.rs");
    if rust_lib.exists() {
        if let Ok(content) = fs::read_to_string(&rust_lib) {
            subs.extend(extract_subscriptions_from_rust_src(&content));
        }
    }

    let ts_index = project_dir.join("assembly/index.ts");
    if ts_index.exists() {
        if let Ok(content) = fs::read_to_string(&ts_index) {
            subs.extend(extract_subscriptions_from_ts_src(&content));
        }
    }

    subs.sort();
    subs.dedup();
    subs
}

pub fn validate_cloudevent_payload(
    payload_val: &serde_json::Value,
    matched_channel_msg: Option<&serde_json::Value>,
) -> PayloadValidationResult {
    let specversion = payload_val.get("specversion").and_then(|v| v.as_str());
    let id = payload_val.get("id").and_then(|v| v.as_str());
    let event_type = payload_val.get("type").and_then(|v| v.as_str());
    let source = payload_val.get("source").and_then(|v| v.as_str());
    let hlc = payload_val.get("hlc").and_then(|v| v.as_str());

    let is_cloudevent = specversion.is_some() || id.is_some() || event_type.is_some();

    if is_cloudevent {
        let mut missing = Vec::new();
        if specversion != Some("1.0") {
            missing.push("specversion must be '1.0'");
        }
        if id.unwrap_or("").trim().is_empty() {
            missing.push("missing non-empty 'id'");
        }
        if event_type.unwrap_or("").trim().is_empty() {
            missing.push("missing non-empty 'type'");
        }
        if source.unwrap_or("").trim().is_empty() {
            missing.push("missing non-empty 'source'");
        }

        if !missing.is_empty() {
            return PayloadValidationResult {
                is_cloudevent: true,
                specversion: specversion.map(String::from),
                id: id.map(String::from),
                event_type: event_type.map(String::from),
                source: source.map(String::from),
                hlc: hlc.map(String::from),
                valid: false,
                details: format!("Invalid CloudEvents 1.0 envelope: {}", missing.join(", ")),
            };
        }

        if payload_val.get("data").is_none() {
            return PayloadValidationResult {
                is_cloudevent: true,
                specversion: specversion.map(String::from),
                id: id.map(String::from),
                event_type: event_type.map(String::from),
                source: source.map(String::from),
                hlc: hlc.map(String::from),
                valid: false,
                details: "Missing 'data' field in CloudEvents envelope".into(),
            };
        }

        if let Some(msg) = matched_channel_msg {
            if let Some(payload_schema) = msg.get("payload") {
                if let Some(req_arr) = payload_schema.get("required").and_then(|r| r.as_array()) {
                    let data_obj = payload_val.get("data").and_then(|d| d.as_object());
                    for req in req_arr {
                        if let Some(field) = req.as_str() {
                            let has_field = data_obj.map_or(false, |d| d.contains_key(field));
                            if !has_field {
                                return PayloadValidationResult {
                                    is_cloudevent: true,
                                    specversion: specversion.map(String::from),
                                    id: id.map(String::from),
                                    event_type: event_type.map(String::from),
                                    source: source.map(String::from),
                                    hlc: hlc.map(String::from),
                                    valid: false,
                                    details: format!(
                                        "CloudEvents 'data' payload missing required schema property: '{}'",
                                        field
                                    ),
                                };
                            }
                        }
                    }
                }
            }
        }

        PayloadValidationResult {
            is_cloudevent: true,
            specversion: specversion.map(String::from),
            id: id.map(String::from),
            event_type: event_type.map(String::from),
            source: source.map(String::from),
            hlc: hlc.map(String::from),
            valid: true,
            details: format!(
                "Valid CloudEvents 1.0 envelope (type: {}, id: {})",
                event_type.unwrap_or(""),
                id.unwrap_or("")
            ),
        }
    } else {
        PayloadValidationResult {
            is_cloudevent: false,
            specversion: None,
            id: None,
            event_type: None,
            source: None,
            hlc: None,
            valid: true,
            details: "Valid standard JSON payload (naked data mode)".into(),
        }
    }
}

pub async fn run_validate(
    project_dir: Option<&Path>,
    gateway: &str,
    contract_path: Option<&Path>,
    topics: &[String],
    payload_path: Option<&Path>,
    strict: bool,
    output_json: bool,
) -> Result<ValidationReport> {
    let (content, source_label) = if let Some(p) = contract_path {
        let text = fs::read_to_string(p)
            .with_context(|| format!("Failed to read AsyncAPI contract file from {}", p.display()))?;
        (text, format!("file://{}", p.display()))
    } else {
        let client = reqwest::Client::new();
        let url_v1 = format!("{}/admin/api/v1/asyncapi.json", gateway.trim_end_matches('/'));
        let res = client.get(&url_v1).send().await;
        match res {
            Ok(r) if r.status().is_success() => {
                let text = r.text().await.context("Failed to read response body")?;
                (text, url_v1)
            }
            _ => {
                let url_fallback = format!("{}/admin/api/asyncapi.json", gateway.trim_end_matches('/'));
                let r2 = client
                    .get(&url_fallback)
                    .send()
                    .await
                    .with_context(|| format!("Failed to connect to gateway AsyncAPI endpoint at {url_v1} or {url_fallback}"))?;
                if !r2.status().is_success() {
                    bail!("Gateway AsyncAPI endpoint returned HTTP {}", r2.status());
                }
                let text = r2.text().await.context("Failed to read response body")?;
                (text, url_fallback)
            }
        }
    };

    let doc: serde_json::Value =
        serde_json::from_str(&content).context("Invalid JSON in AsyncAPI specification document")?;

    let asyncapi_ver = doc
        .get("asyncapi")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !asyncapi_ver.starts_with("3.") {
        bail!(
            "Document is not a valid AsyncAPI 3.x contract (found version: '{}')",
            asyncapi_ver
        );
    }

    let title = doc
        .pointer("/info/title")
        .and_then(|v| v.as_str())
        .unwrap_or("SpectraGQL EDA Contract")
        .to_string();
    let version = doc
        .pointer("/info/version")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0.0")
        .to_string();

    let empty_map = serde_json::Map::new();
    let channels_map = doc
        .get("channels")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);
    let ops_map = doc
        .get("operations")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    let (subs, project_label) = if !topics.is_empty() {
        (topics.to_vec(), format!("Explicit CLI Topics ({})", topics.len()))
    } else {
        let p = project_dir.unwrap_or_else(|| Path::new("."));
        let extracted = extract_subscriptions_from_dir(p);
        let label = p.display().to_string();
        (extracted, label)
    };

    let mut matched_subscriptions = Vec::new();
    let mut drift_unmatched = Vec::new();
    let mut matched_channel_addresses = HashSet::new();

    for sub in &subs {
        let mut found = false;
        for (ch_key, ch_val) in channels_map {
            let address = ch_val.get("address").and_then(|a| a.as_str()).unwrap_or(ch_key);
            if topic_matches(sub, address) || topic_matches(address, sub) {
                found = true;
                matched_channel_addresses.insert(address.to_string());

                let mut operations = Vec::new();
                for (_op_key, op_val) in ops_map {
                    let op_ch_ref = op_val.pointer("/channel/$ref").and_then(|r| r.as_str()).unwrap_or("");
                    let action = op_val.get("action").and_then(|a| a.as_str()).unwrap_or("");
                    if op_ch_ref.ends_with(ch_key) || op_ch_ref.ends_with(address) {
                        if !action.is_empty() && !operations.contains(&action.to_string()) {
                            operations.push(action.to_string());
                        }
                    }
                }
                if operations.is_empty() {
                    operations.push("receive".to_string());
                }

                let mut content_type = "application/json".to_string();
                let mut cloudevents_conformant = false;
                let mut message_name = None;

                if let Some(msgs) = ch_val.get("messages").and_then(|m| m.as_object()) {
                    for (m_key, m_val) in msgs {
                        message_name = Some(m_key.clone());
                        let resolved_msg = if let Some(ref_str) = m_val.get("$ref").and_then(|r| r.as_str()) {
                            let ptr = ref_str.trim_start_matches('#');
                            doc.pointer(ptr)
                        } else {
                            Some(m_val)
                        };

                        if let Some(msg) = resolved_msg {
                            if let Some(ct) = msg.get("contentType").and_then(|c| c.as_str()) {
                                content_type = ct.to_string();
                                if ct == "application/cloudevents+json" {
                                    cloudevents_conformant = true;
                                }
                            }
                            if msg.get("headers").is_some() || msg.get("payload").is_some() {
                                let s = msg.to_string();
                                if s.contains("ce-id") || s.contains("ce-type") || s.contains("specversion") {
                                    cloudevents_conformant = true;
                                }
                            }
                        }
                    }
                }

                matched_subscriptions.push(MatchedSubscription {
                    subscription: sub.clone(),
                    channel_address: address.to_string(),
                    operations,
                    content_type,
                    cloudevents_conformant,
                    message_name,
                });
            }
        }
        if !found {
            drift_unmatched.push(sub.clone());
        }
    }

    let mut available_unmapped = Vec::new();
    for (ch_key, ch_val) in channels_map {
        let address = ch_val.get("address").and_then(|a| a.as_str()).unwrap_or(ch_key);
        if !matched_channel_addresses.contains(address) {
            available_unmapped.push(address.to_string());
        }
    }
    available_unmapped.sort();

    let payload_result = if let Some(p_path) = payload_path {
        let p_bytes = fs::read_to_string(p_path)
            .with_context(|| format!("Failed to read payload file {}", p_path.display()))?;
        let p_val: serde_json::Value =
            serde_json::from_str(&p_bytes).context("Payload file is not valid JSON")?;
        Some(validate_cloudevent_payload(&p_val, None))
    } else {
        None
    };

    let passed = drift_unmatched.is_empty() && payload_result.as_ref().map_or(true, |p| p.valid);

    let report = ValidationReport {
        contract_title: title.clone(),
        contract_version: version.clone(),
        asyncapi_version: asyncapi_ver.clone(),
        source: source_label.clone(),
        total_channels: channels_map.len(),
        matched_subscriptions: matched_subscriptions.clone(),
        available_unmapped_channels: available_unmapped.clone(),
        drift_unmatched_subscriptions: drift_unmatched.clone(),
        passed,
        payload_result: payload_result.clone(),
    };

    if output_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("─────────────────────────────────────────────────────────────");
        println!("  SPECTRAFLUX ASYNCAPI 3.0 CONTRACT VALIDATOR");
        println!("─────────────────────────────────────────────────────────────");
        println!("  Contract:       {title} v{version}");
        println!("  AsyncAPI:       {asyncapi_ver}");
        println!("  Source:         {source_label}");
        println!("  Channels:       {}", channels_map.len());
        println!("  Project:        {project_label}");

        println!("\n  SUBSCRIPTION VERIFICATION:");
        if matched_subscriptions.is_empty() && drift_unmatched.is_empty() {
            println!("    (No subscriptions found or passed)");
        } else {
            for m in &matched_subscriptions {
                let ce_tag = if m.cloudevents_conformant {
                    "Conforming (CloudEvents 1.0)"
                } else {
                    "Standard JSON"
                };
                println!("    ✓ MATCH: {} -> {}", m.subscription, m.channel_address);
                println!(
                    "      Action: {} | Content-Type: {} | Schema: {}",
                    m.operations.join(", "),
                    m.content_type,
                    ce_tag
                );
            }

            for d in &drift_unmatched {
                println!("    ✗ DRIFT: {d}");
                println!("      Subscription has no matching channel in AsyncAPI contract!");
            }
        }

        if !available_unmapped.is_empty() {
            println!("\n  AVAILABLE UNMAPPED CHANNELS ({}):", available_unmapped.len());
            for ch in &available_unmapped {
                println!("    • {ch}");
            }
        }

        if let Some(ref pv) = payload_result {
            println!("\n  PAYLOAD VALIDATION:");
            if pv.valid {
                println!("    ✓ {}", pv.details);
            } else {
                println!("    ✗ {}", pv.details);
            }
        }

        println!("─────────────────────────────────────────────────────────────");
        if passed {
            println!(
                "✓ Contract validation passed! {} subscription(s) conform to AsyncAPI 3.0 contract.",
                matched_subscriptions.len()
            );
        } else {
            println!(
                "✗ Contract validation failed: {} drift subscription(s) detected.",
                drift_unmatched.len()
            );
        }
        println!("─────────────────────────────────────────────────────────────");
    }

    if strict && !passed {
        bail!(
            "Contract validation failed: {} unmatched subscription(s) or invalid payload detected.",
            drift_unmatched.len()
        );
    }

    Ok(report)
}
