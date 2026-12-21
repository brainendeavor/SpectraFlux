use crate::broker::{BrokerConsumerAdapter, BrokerMessage};
use crate::config::ResilienceConfig;
use crate::deployer::FluxcellDeployer;
use crate::storage::FluxStorage;
use crate::telemetry::{DomainOperationTrace, DomainTraceStorage, FluxcellStepSpan, HostCallSpan, TelemetryClient};
use crate::wasm::WasmHost;
use futures_util::StreamExt;
use std::sync::Arc;
use std::time::Duration;

pub struct EventProcessor {
    broker: Arc<dyn BrokerConsumerAdapter>,
    wasm_host: Arc<WasmHost>,
    telemetry: Arc<TelemetryClient>,
    storage: Arc<dyn FluxStorage>,
    deployer: Option<Arc<FluxcellDeployer>>,
    trace_storage: Option<Arc<DomainTraceStorage>>,
    resilience: ResilienceConfig,
    worker_id: String,
    dynamic_state: Option<Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>>,
}

impl EventProcessor {
    pub fn new(
        broker: Arc<dyn BrokerConsumerAdapter>,
        wasm_host: Arc<WasmHost>,
        telemetry: Arc<TelemetryClient>,
        storage: Arc<dyn FluxStorage>,
        deployer: Option<Arc<FluxcellDeployer>>,
        trace_storage: Option<Arc<DomainTraceStorage>>,
        resilience: ResilienceConfig,
        worker_id: String,
    ) -> Self {
        Self {
            broker,
            wasm_host,
            telemetry,
            storage,
            deployer,
            trace_storage,
            resilience,
            worker_id,
            dynamic_state: None,
        }
    }

    pub fn with_dynamic_state(
        mut self,
        dynamic_state: Arc<arc_swap::ArcSwap<crate::dynamic_state::DynamicChassisState>>,
    ) -> Self {
        self.dynamic_state = Some(dynamic_state);
        self
    }

    fn debug_cfg(&self) -> crate::config::DebugConfig {
        if let Some(ds) = &self.dynamic_state {
            ds.load().config.debug.clone()
        } else {
            crate::config::DebugConfig::from_env()
        }
    }

    pub fn spawn_consumer_loop(self: Arc<Self>, subjects: Vec<String>, group: String) {
        const MAX_CONCURRENT_MESSAGES: usize = 64;
        tokio::spawn(async move {
            match self.broker.subscribe(&subjects, &group).await {
                Ok(mut stream) => {
                    log::info!(
                        "Broker consumer subscribed to subjects: {:?} (max_concurrency={})",
                        subjects,
                        MAX_CONCURRENT_MESSAGES
                    );
                    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_MESSAGES));
                    while let Some(msg) = stream.next().await {
                        let permit = match semaphore.clone().acquire_owned().await {
                            Ok(p) => p,
                            Err(_) => break,
                        };
                        let processor = Arc::clone(&self);
                        tokio::spawn(async move {
                            let _permit = permit;
                            processor.process_message(&msg).await;
                        });
                    }
                }
                Err(e) => {
                    log::warn!("Broker subscription could not be established: {}", e);
                }
            }
        });
    }

    pub async fn process_message(&self, msg: &BrokerMessage) {
        let debug = self.debug_cfg();
        if debug.broker_enabled() {
            log::info!(
                "[DEBUG:broker] Received event id='{}' topic='{}' attempt={} payload_bytes={}",
                msg.id,
                msg.topic,
                msg.delivery_attempt,
                msg.payload.len()
            );
        }
        self.telemetry.increment_processed(None);
        self.telemetry.record_log(
            "INFO",
            &format!("Processed event id={} topic={}", msg.id, msg.topic),
            None,
        );

        let start_trace = std::time::Instant::now();
        let started_at = chrono::Utc::now().to_rfc3339();

        let (command_id, hlc, operation_name, initial_input) =
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&msg.payload) {
                let cid = msg
                    .cloudevent_id()
                    .map(|s| s.to_string())
                    .or_else(|| {
                        val.pointer("/id")
                            .or_else(|| val.pointer("/requestId"))
                            .or_else(|| val.pointer("/commandId"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_else(|| {
                        if !msg.id.is_empty() {
                            msg.id.clone()
                        } else {
                            uuid::Uuid::now_v7().to_string()
                        }
                    });

                let h = msg
                    .cloudevent_hlc()
                    .map(|s| s.to_string())
                    .or_else(|| {
                        val.pointer("/hlc").map(|v| {
                            if v.is_string() {
                                v.as_str().unwrap_or_default().to_string()
                            } else {
                                v.to_string()
                            }
                        })
                    })
                    .unwrap_or_else(|| format!("{}", chrono::Utc::now().timestamp_micros()));

                let op = msg
                    .cloudevent_operation()
                    .map(|s| s.to_string())
                    .or_else(|| {
                        msg.cloudevent_type().map(|t| {
                            t.strip_prefix("io.spectragql.command.")
                                .or_else(|| t.strip_prefix("io.spectragql.event."))
                                .unwrap_or(t)
                                .to_string()
                        })
                    })
                    .or_else(|| {
                        val.pointer("/operation")
                            .or_else(|| val.pointer("/operationName"))
                            .or_else(|| val.pointer("/gql/operationName"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_else(|| {
                        msg.topic.split('.').last().unwrap_or("unknown").to_string()
                    });

                let inp = if let Some(data) = val.pointer("/data") {
                    data.pointer("/variables")
                        .or_else(|| data.pointer("/input"))
                        .cloned()
                        .unwrap_or_else(|| data.clone())
                } else {
                    val.pointer("/gql/jsonBody")
                        .or_else(|| val.pointer("/gql/variables"))
                        .or_else(|| val.pointer("/variables"))
                        .or_else(|| val.pointer("/request/gql/jsonBody"))
                        .cloned()
                        .unwrap_or_else(|| val.clone())
                };

                (cid, h, op, inp)
            } else {
                let cid = msg
                    .cloudevent_id()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| {
                        if !msg.id.is_empty() {
                            msg.id.clone()
                        } else {
                            uuid::Uuid::now_v7().to_string()
                        }
                    });

                let h = msg
                    .cloudevent_hlc()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("{}", chrono::Utc::now().timestamp_micros()));

                let op = msg
                    .cloudevent_operation()
                    .map(|s| s.to_string())
                    .or_else(|| {
                        msg.cloudevent_type().map(|t| {
                            t.strip_prefix("io.spectragql.command.")
                                .or_else(|| t.strip_prefix("io.spectragql.event."))
                                .unwrap_or(t)
                                .to_string()
                        })
                    })
                    .unwrap_or_else(|| {
                        msg.topic.split('.').last().unwrap_or("unknown").to_string()
                    });

                (cid, h, op, serde_json::Value::Null)
            };

        let mut steps: Vec<FluxcellStepSpan> = Vec::new();

        // 1. Handle remote deployment events
        self.handle_deployment_event(msg).await;

        // 2. Handle built-in fluxcell event routing
        self.handle_builtin_events(msg, &mut steps).await;

        // 3. Dispatch event to matching WASM fluxcells
        let subscribed_cells = self.wasm_host.find_subscribed_fluxcells(&msg.topic);
        if debug.broker_enabled() {
            log::info!(
                "[DEBUG:broker] Event id='{}' topic='{}' builtin_steps={} matched_wasm_cells={:?}",
                msg.id,
                msg.topic,
                steps.len(),
                subscribed_cells
            );
        }
        let mut all_succeeded = !steps.iter().any(|s| s.error.is_some());
        let mut dlq_requested = false;
        let mut failure_reason = steps.iter().find_map(|s| s.error.clone()).unwrap_or_default();

        for cell_name in subscribed_cells {
            if let Ok(mut payload_val) = serde_json::from_slice::<serde_json::Value>(&msg.payload) {
                if let Some(obj) = payload_val.as_object_mut() {
                    if !msg.headers.is_empty() && !obj.contains_key("headers") && !obj.contains_key("_headers") {
                        if let Ok(h_val) = serde_json::to_value(&msg.headers) {
                            obj.insert("headers".to_string(), h_val);
                        }
                    }
                    if !obj.contains_key("topic") {
                        obj.insert("topic".to_string(), serde_json::Value::String(msg.topic.clone()));
                    }
                }
                let wasm_exec = self.wasm_host.clone();
                let tele_exec = self.telemetry.clone();
                let topic = msg.topic.clone();
                let cell = cell_name.clone();

                let step_start = std::time::Instant::now();
                let step_start_iso = chrono::Utc::now().to_rfc3339();

                let (res, host_calls) = wasm_exec
                    .invoke_event_with_spans_async(&cell, &payload_val)
                    .await;

                let step_duration_ms = step_start.elapsed().as_secs_f64() * 1000.0;

                let (step_status, step_error, output_preview) = match &res {
                    Ok(r) => {
                        let status_str = r.get("status").and_then(|s| s.as_str()).unwrap_or("ok");
                        if status_str == "dead_letter" || status_str == "dead-letter" {
                            dlq_requested = true;
                            failure_reason = format!(
                                "Fluxcell '{}' requested dead_letter: {:?}",
                                cell_name,
                                r.get("error")
                            );
                            all_succeeded = false;
                            ("dead_letter".to_string(), Some(failure_reason.clone()), Some(r.clone()))
                        } else if status_str == "nack" || status_str == "error" {
                            all_succeeded = false;
                            failure_reason = format!(
                                "Fluxcell '{}' returned nack: {:?}",
                                cell_name,
                                r.get("error")
                            );
                            ("error".to_string(), Some(failure_reason.clone()), Some(r.clone()))
                        } else {
                            tele_exec.record_log(
                                "INFO",
                                &format!(
                                    "Fluxcell '{}' processed event topic='{}': status={}",
                                    cell_name, topic, status_str
                                ),
                                None,
                            );
                            ("ok".to_string(), None, Some(r.clone()))
                        }
                    }
                    Err(e) => {
                        all_succeeded = false;
                        failure_reason = format!("Fluxcell '{}' failed: {}", cell_name, e);
                        tele_exec.increment_error();
                        tele_exec.record_log(
                            "ERROR",
                            &format!(
                                "Fluxcell '{}' failed to process event topic='{}': {}",
                                cell_name, topic, e
                            ),
                            None,
                        );
                        ("error".to_string(), Some(e.to_string()), None)
                    }
                };

                steps.push(FluxcellStepSpan {
                    fluxcell_name: cell_name.clone(),
                    topic: topic.clone(),
                    function_name: "on_event".to_string(),
                    start_time: step_start_iso,
                    duration_ms: step_duration_ms,
                    status: step_status,
                    input_preview: Some(payload_val.clone()),
                    output_preview,
                    error: step_error,
                    host_calls,
                });

                if !all_succeeded {
                    break;
                }
            }
        }

        // 4. Record Domain Operation Trace
        let total_duration_ms = start_trace.elapsed().as_secs_f64() * 1000.0;
        let completed_at = chrono::Utc::now().to_rfc3339();
        let trace_status = if all_succeeded && !dlq_requested {
            "completed".to_string()
        } else if dlq_requested {
            "dlq".to_string()
        } else {
            "failed".to_string()
        };

        let terminal_output = steps.last().and_then(|s| s.output_preview.clone());

        let trace = DomainOperationTrace {
            command_id,
            hlc,
            topic: msg.topic.clone(),
            operation_name,
            ingress: "QUEUE".to_string(),
            worker_id: self.worker_id.clone(),
            status: trace_status,
            total_duration_ms,
            started_at,
            completed_at,
            initial_input,
            steps,
            terminal_output,
            error: if all_succeeded && !dlq_requested {
                None
            } else {
                Some(failure_reason.clone())
            },
        };

        if let Some(store) = &self.trace_storage {
            let _ = store.record_trace(&trace).await;
        }

        // 5. Broker Acknowledgment & Resilient Retry / DLQ
        if all_succeeded && !dlq_requested {
            let _ = self.broker.ack(msg).await;
        } else if dlq_requested || msg.delivery_attempt >= self.resilience.max_retries {
            if self.resilience.dlq_enabled {
                let dlq_topic = format!("{}{}", self.resilience.dlq_topic_prefix, msg.topic);
                let envelope = serde_json::json!({
                    "messageId": msg.id,
                    "originalTopic": msg.topic,
                    "payload": serde_json::from_slice::<serde_json::Value>(&msg.payload).unwrap_or(serde_json::Value::Null),
                    "deliveryAttempts": msg.delivery_attempt,
                    "reason": failure_reason,
                    "failedAt": chrono::Utc::now().to_rfc3339(),
                });
                if let Ok(dlq_bytes) = serde_json::to_vec(&envelope) {
                    let _ = self.broker.publish(&dlq_topic, &dlq_bytes).await;
                    self.telemetry.record_log(
                        "WARN",
                        &format!(
                            "Event '{}' routed to DLQ topic '{}' after {} attempts: {}",
                            msg.id, dlq_topic, msg.delivery_attempt, failure_reason
                        ),
                        None,
                    );
                }
            }
            let _ = self.broker.ack(msg).await;
        } else {
            let exp_factor = 2u64.saturating_pow(msg.delivery_attempt.saturating_sub(1));
            let base_delay = self.resilience.backoff_initial_ms.saturating_mul(exp_factor);
            let capped_delay = base_delay.min(self.resilience.backoff_max_ms);
            let jitter = (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos() as u64 % 50)
                .min(capped_delay / 4);
            let delay = Duration::from_millis(capped_delay + jitter);
            self.telemetry.record_log(
                "WARN",
                &format!(
                    "Event '{}' nacked (attempt {}/{}), retrying in {:?}: {}",
                    msg.id, msg.delivery_attempt, self.resilience.max_retries, delay, failure_reason
                ),
                None,
            );
            let _ = self.broker.nack(msg, delay).await;
        }
    }

    async fn handle_deployment_event(&self, msg: &BrokerMessage) {
        if let Some(dep) = &self.deployer {
            if msg.topic.ends_with("deployfluxcell") || msg.topic == "deployer.deploy" {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&msg.payload) {
                    let name = val
                        .pointer("/request/gql/jsonBody/variables/name")
                        .or_else(|| val.pointer("/variables/name"))
                        .or_else(|| val.pointer("/name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let artifact_url = val
                        .pointer("/request/gql/jsonBody/variables/artifactUrl")
                        .or_else(|| val.pointer("/request/gql/jsonBody/variables/artifact_url"))
                        .or_else(|| val.pointer("/variables/artifactUrl"))
                        .or_else(|| val.pointer("/artifact_url"))
                        .or_else(|| val.pointer("/artifactUrl"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let sha256 = val
                        .pointer("/request/gql/jsonBody/variables/sha256")
                        .or_else(|| val.pointer("/variables/sha256"))
                        .or_else(|| val.pointer("/sha256"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let mount_path = val
                        .pointer("/request/gql/jsonBody/variables/mountPath")
                        .or_else(|| val.pointer("/request/gql/jsonBody/variables/mount_path"))
                        .or_else(|| val.pointer("/variables/mountPath"))
                        .or_else(|| val.pointer("/mount_path"))
                        .or_else(|| val.pointer("/mountPath"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();

                    if !name.is_empty() && !artifact_url.is_empty() && !sha256.is_empty() {
                        log::info!(
                            "Received deployFluxcell event for '{}' from '{}'",
                            name,
                            artifact_url
                        );
                        // Await staging directly so the broker message is only ACKed after
                        // remote artifact download & SHA-256 verification complete.
                        match dep
                            .stage_remote_artifact(
                                name,
                                artifact_url,
                                sha256,
                                mount_path,
                                None,
                                None,
                                None,
                            )
                            .await
                        {
                            Ok(rec) => log::info!(
                                "Successfully staged remote fluxcell '{}' (status: {:?})",
                                rec.name,
                                rec.status
                            ),
                            Err(e) => log::error!("Failed to stage remote fluxcell '{}': {}", name, e),
                        }
                    }
                }
            } else if msg.topic.ends_with("activatefluxcell") || msg.topic == "deployer.activate" {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&msg.payload) {
                    let name = val
                        .pointer("/request/gql/jsonBody/variables/name")
                        .or_else(|| val.pointer("/variables/name"))
                        .or_else(|| val.pointer("/name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let sha256 = val
                        .pointer("/request/gql/jsonBody/variables/sha256")
                        .or_else(|| val.pointer("/variables/sha256"))
                        .or_else(|| val.pointer("/sha256"))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    if !name.is_empty() && !sha256.is_empty() {
                        match dep.activate(name, sha256) {
                            Ok(rec) => log::info!("Activated fluxcell '{}' into production", rec.name),
                            Err(e) => log::error!("Failed to activate fluxcell '{}': {}", name, e),
                        }
                    }
                }
            }
        }
    }

    async fn handle_builtin_events(&self, msg: &BrokerMessage, steps: &mut Vec<FluxcellStepSpan>) {
        if msg.topic.ends_with("requestmagiclink") || msg.topic == "auth.magic_link" {
            let debug = self.debug_cfg();
            let step_start = std::time::Instant::now();
            let step_start_iso = chrono::Utc::now().to_rfc3339();

            let payload_val: Option<serde_json::Value> = serde_json::from_slice(&msg.payload).ok();
            let payload_ref = payload_val.as_ref();

            let app_override = payload_ref.and_then(|val| {
                val.pointer("/request/gql/jsonBody/variables/app_id")
                    .or_else(|| val.pointer("/request/gql/jsonBody/variables/app"))
                    .or_else(|| val.pointer("/request/gql/jsonBody/variables/tenant"))
                    .or_else(|| val.pointer("/variables/app_id"))
                    .or_else(|| val.pointer("/variables/app"))
                    .or_else(|| val.pointer("/variables/tenant"))
                    .or_else(|| val.pointer("/app_id"))
                    .or_else(|| val.pointer("/app"))
                    .or_else(|| val.pointer("/tenant"))
                    .or_else(|| val.pointer("/appName"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });

            let auth_policy = if let Some(ds) = &self.dynamic_state {
                let s = ds.load();
                s.config.auth.resolve_for_app(app_override.as_deref())
            } else {
                crate::config::AuthConfig::default().resolve_for_app(app_override.as_deref())
            };

            if !auth_policy.allow_magic_link_login {
                let reason = "Magic-link sign-in is disabled for this app";
                log::warn!("[authn] Broker magic-link rejected (topic='{}', app={:?}): {}", msg.topic, app_override, reason);
                self.telemetry.record_log("WARN", reason, None);
                steps.push(FluxcellStepSpan {
                    fluxcell_name: "authn".to_string(),
                    topic: msg.topic.clone(),
                    function_name: "issue_magic_link_otp".to_string(),
                    start_time: step_start_iso,
                    duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                    status: "rejected".to_string(),
                    input_preview: Some(serde_json::json!({ "app_id": auth_policy.app_id })),
                    output_preview: Some(serde_json::json!({ "status": "rejected", "reason": reason })),
                    error: Some(reason.to_string()),
                    host_calls: Vec::new(),
                });
                return;
            }

            // Guard against replaying stale/expired magic-link requests from NATS JetStream backlog
            if let Some(age_secs) = extract_event_age_secs(msg, payload_ref) {
                if age_secs > auth_policy.magic_link_ttl_secs {
                    let reason = format!(
                        "Skipped expired magic-link event (age {}s exceeds magic_link_ttl_secs {}s)",
                        age_secs, auth_policy.magic_link_ttl_secs
                    );
                    log::warn!("[authn] {} (topic='{}', app={:?})", reason, msg.topic, app_override);
                    self.telemetry.record_log("WARN", &reason, None);
                    let step_duration_ms = step_start.elapsed().as_secs_f64() * 1000.0;
                    steps.push(FluxcellStepSpan {
                        fluxcell_name: "authn".to_string(),
                        topic: msg.topic.clone(),
                        function_name: "issue_magic_link_otp".to_string(),
                        start_time: step_start_iso,
                        duration_ms: step_duration_ms,
                        status: "skipped_expired".to_string(),
                        input_preview: Some(serde_json::json!({
                            "app_id": auth_policy.app_id,
                            "age_secs": age_secs,
                            "ttl_secs": auth_policy.magic_link_ttl_secs,
                        })),
                        output_preview: Some(serde_json::json!({
                            "status": "skipped_expired",
                            "reason": reason,
                        })),
                        error: None,
                        host_calls: Vec::new(),
                    });
                    return;
                }
            }

            let email_opt = payload_ref.and_then(|val| {
                val.pointer("/request/gql/jsonBody/variables/email")
                    .or_else(|| val.pointer("/variables/email"))
                    .or_else(|| val.pointer("/email"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
            });

            let email = match email_opt {
                Some(e) => {
                    if let Err(reason) = auth_policy.validate_email(&e) {
                        let step_duration_ms = step_start.elapsed().as_secs_f64() * 1000.0;
                        steps.push(FluxcellStepSpan {
                            fluxcell_name: "authn".to_string(),
                            topic: msg.topic.clone(),
                            function_name: "issue_magic_link_otp".to_string(),
                            start_time: step_start_iso,
                            duration_ms: step_duration_ms,
                            status: "rejected".to_string(),
                            input_preview: Some(serde_json::json!({
                                "email": e,
                                "app_id": auth_policy.app_id,
                            })),
                            output_preview: Some(serde_json::json!({
                                "status": "rejected",
                                "reason": reason,
                            })),
                            error: Some(reason.to_string()),
                            host_calls: Vec::new(),
                        });
                        log::warn!(
                            "[authn] Broker magic-link rejected (topic='{}', app={:?}, email='{}'): {}",
                            msg.topic,
                            app_override,
                            e,
                            reason
                        );
                        self.telemetry.record_log(
                            "WARN",
                            &format!("Rejected magic link request for '{}': {}", e, reason),
                            None,
                        );
                        return;
                    }
                    e
                }
                None => {
                    let reason = "Missing required 'email' field in magic link request";
                    log::warn!(
                        "[authn] Broker magic-link rejected (topic='{}', app={:?}): {}",
                        msg.topic,
                        app_override,
                        reason
                    );
                    let step_duration_ms = step_start.elapsed().as_secs_f64() * 1000.0;
                    steps.push(FluxcellStepSpan {
                        fluxcell_name: "authn".to_string(),
                        topic: msg.topic.clone(),
                        function_name: "issue_magic_link_otp".to_string(),
                        start_time: step_start_iso,
                        duration_ms: step_duration_ms,
                        status: "rejected".to_string(),
                        input_preview: Some(serde_json::json!({
                            "app_id": auth_policy.app_id,
                        })),
                        output_preview: Some(serde_json::json!({
                            "status": "rejected",
                            "reason": reason,
                        })),
                        error: Some(reason.to_string()),
                        host_calls: Vec::new(),
                    });
                    self.telemetry.record_log("WARN", reason, None);
                    return;
                }
            };

            // Enforce per-email rate limit consistently with `POST /authn/magic-link/request`
            if let Ok(rl) = crate::auth_core::ratelimit::check_rate_limit(
                self.storage.as_ref(),
                "ml_email",
                &auth_policy.app_id,
                &email,
                5,
                900,
            )
            .await
            {
                if !rl.allowed {
                    let reason = format!("Rate limited magic-link request (retry_after={}s)", rl.retry_after_secs);
                    log::warn!("[authn] {} (topic='{}', app='{}', email='{}')", reason, msg.topic, auth_policy.app_id, email);
                    self.telemetry.record_log("WARN", &reason, None);
                    steps.push(FluxcellStepSpan {
                        fluxcell_name: "authn".to_string(),
                        topic: msg.topic.clone(),
                        function_name: "issue_magic_link_otp".to_string(),
                        start_time: step_start_iso,
                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                        status: "rate_limited".to_string(),
                        input_preview: Some(serde_json::json!({
                            "email": email,
                            "app_id": auth_policy.app_id,
                        })),
                        output_preview: Some(serde_json::json!({
                            "status": "rate_limited",
                            "retry_after_secs": rl.retry_after_secs,
                        })),
                        error: Some(reason),
                        host_calls: Vec::new(),
                    });
                    return;
                }
            }

            // Enforce signup_mode / user eligibility when PostgreSQL is configured
            let mut existing_user_id: Option<String> = None;
            #[cfg(feature = "postgres")]
            if let Some(pool) = self.wasm_host.default_pg_pool() {
                let existing = crate::auth_core::repo::find_user_by_email(&pool, &auth_policy.app_id, &email)
                    .await
                    .ok()
                    .flatten();
                let eligible = match (&existing, auth_policy.signup_mode) {
                    (Some(u), _) => u.status != "disabled",
                    (None, crate::config::SignupMode::Open) => true,
                    (None, _) => false,
                };
                if !eligible {
                    let reason = "User is not eligible for magic-link sign-in under current signup_mode";
                    log::warn!(
                        "[authn] Broker magic-link skipped (topic='{}', app='{}', email='{}'): {}",
                        msg.topic,
                        auth_policy.app_id,
                        email,
                        reason
                    );
                    steps.push(FluxcellStepSpan {
                        fluxcell_name: "authn".to_string(),
                        topic: msg.topic.clone(),
                        function_name: "issue_magic_link_otp".to_string(),
                        start_time: step_start_iso,
                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                        status: "skipped_ineligible".to_string(),
                        input_preview: Some(serde_json::json!({
                            "email": email,
                            "app_id": auth_policy.app_id,
                        })),
                        output_preview: Some(serde_json::json!({
                            "status": "skipped_ineligible",
                            "reason": reason,
                        })),
                        error: None,
                        host_calls: Vec::new(),
                    });
                    return;
                }
                existing_user_id = existing.map(|u| u.id.to_string());
            }

            let redirect_uri = payload_ref.and_then(|val| {
                val.pointer("/request/gql/jsonBody/variables/redirectUri")
                    .or_else(|| val.pointer("/request/gql/jsonBody/variables/redirect_uri"))
                    .or_else(|| val.pointer("/variables/redirectUri"))
                    .or_else(|| val.pointer("/variables/redirect_uri"))
                    .or_else(|| val.pointer("/redirect_uri"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });

            let app_name_override = payload_ref.and_then(|val| {
                val.pointer("/request/gql/jsonBody/variables/appName")
                    .or_else(|| val.pointer("/variables/appName"))
                    .or_else(|| val.pointer("/branding/appName"))
                    .or_else(|| val.pointer("/appName"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });

            let logo_url_override = payload_ref.and_then(|val| {
                val.pointer("/request/gql/jsonBody/variables/logoUrl")
                    .or_else(|| val.pointer("/variables/logoUrl"))
                    .or_else(|| val.pointer("/branding/logoUrl"))
                    .or_else(|| val.pointer("/logoUrl"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });

            let accent_color_override = payload_ref.and_then(|val| {
                val.pointer("/request/gql/jsonBody/variables/accentColor")
                    .or_else(|| val.pointer("/variables/accentColor"))
                    .or_else(|| val.pointer("/branding/accentColor"))
                    .or_else(|| val.pointer("/accentColor"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });

            let otp_ttl = auth_policy.magic_link_ttl_secs;
            let kv_start = std::time::Instant::now();
            let otp_res = crate::auth_core::otp::issue_otp(
                self.storage.as_ref(),
                &auth_policy.app_id,
                existing_user_id,
                &email,
                crate::auth_core::otp::OtpPurpose::MagicLogin,
                redirect_uri,
                otp_ttl,
            )
            .await;
            let kv_duration_us = kv_start.elapsed().as_micros() as u64;

            let issued = match otp_res {
                Ok(otp) => otp,
                Err(e) => {
                    let err_msg = format!("Failed to issue magic-link OTP: {}", e);
                    log::error!("[authn] {}", err_msg);
                    self.telemetry.record_log("ERROR", &err_msg, None);
                    steps.push(FluxcellStepSpan {
                        fluxcell_name: "authn".to_string(),
                        topic: msg.topic.clone(),
                        function_name: "issue_magic_link_otp".to_string(),
                        start_time: step_start_iso,
                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                        status: "error".to_string(),
                        input_preview: Some(serde_json::json!({
                            "email": email,
                            "app_id": auth_policy.app_id,
                        })),
                        output_preview: None,
                        error: Some(err_msg),
                        host_calls: vec![HostCallSpan {
                            call_type: "otp:issue".to_string(),
                            target: "authn:otp:magic_login".to_string(),
                            duration_us: kv_duration_us,
                            status: "error".to_string(),
                            detail: Some(format!("ttl: {}s, email: {}", otp_ttl, email)),
                        }],
                    });
                    return;
                }
            };

            let host_calls = vec![HostCallSpan {
                call_type: "otp:issue".to_string(),
                target: "authn:otp:magic_login".to_string(),
                duration_us: kv_duration_us,
                status: "ok".to_string(),
                detail: Some(format!("ttl: {}s, email: {}", issued.ttl_secs, email)),
            }];

            // Resolve dynamic mailer configuration (app override > dynamic chassis state > 12-factor defaults)
            let mailer_cfg = if let Some(ds) = &self.dynamic_state {
                let s = ds.load();
                s.mailer_registry.get_config(app_override.as_deref()).clone()
            } else {
                crate::mailer::MailerConfig::from_env()
            };

            let branding = fluxcell_authn::templates::EmailBranding {
                app_name: app_name_override.unwrap_or_else(|| mailer_cfg.app_name.clone()),
                logo_url: logo_url_override.or_else(|| mailer_cfg.logo_url.clone()),
                accent_color: accent_color_override.or_else(|| mailer_cfg.accent_color.clone()),
                base_url: mailer_cfg.base_url.clone(),
            };

            let rendered = fluxcell_authn::templates::render_otp_email(
                &branding,
                &email,
                fluxcell_authn::templates::OtpPurpose::MagicLogin,
                &issued.token,
                &issued.code,
                issued.ttl_secs,
                "/authn",
            );

            if debug.auth_enabled() || debug.broker_enabled() {
                log::info!(
                    "[DEBUG:auth] Broker magic-link resolved via authn: topic='{}' email='{}' app='{}' provider={:?} from='{}' base_url='{}' api_key_configured={}",
                    msg.topic,
                    email,
                    auth_policy.app_id,
                    mailer_cfg.provider,
                    mailer_cfg.from_email,
                    mailer_cfg.base_url,
                    mailer_cfg.api_key.is_some()
                );
            }
            let mail_res = crate::mailer::send_transactional_email_with_debug(
                &mailer_cfg,
                &email,
                &rendered.subject,
                &rendered.html_body,
                &rendered.text_body,
                debug.mailer_enabled(),
            )
            .await;

            let step_duration_ms = step_start.elapsed().as_secs_f64() * 1000.0;
            let mail_err = mail_res.err();
            steps.push(FluxcellStepSpan {
                fluxcell_name: "authn".to_string(),
                topic: msg.topic.clone(),
                function_name: "issue_magic_link_otp".to_string(),
                start_time: step_start_iso,
                duration_ms: step_duration_ms,
                status: if mail_err.is_none() { "ok".to_string() } else { "email_dispatch_error".to_string() },
                input_preview: Some(serde_json::json!({
                    "email": email,
                    "appName": branding.app_name,
                    "provider": format!("{:?}", mailer_cfg.provider),
                    "app_id": auth_policy.app_id,
                })),
                output_preview: Some(serde_json::json!({
                    "status": "minted",
                    "token": "[REDACTED]",
                    "code": "[REDACTED]",
                    "appName": branding.app_name,
                    "verify_url": "[REDACTED]"
                })),
                error: mail_err.clone(),
                host_calls,
            });

            self.telemetry.record_log(
                if mail_err.is_none() { "INFO" } else { "WARN" },
                &format!(
                    "Issued authn magic-link OTP for {} (provider: {:?}, status: {})",
                    email,
                    mailer_cfg.provider,
                    if let Some(e) = mail_err { format!("mail_failed: {}", e) } else { "mail_dispatched".to_string() }
                ),
                None,
            );
        }
    }
}

/// Extracts the age in seconds of a broker event from its CloudEvents `time` / `timestamp` / `createdAt`
/// or SpectraGQL HLC timestamp (`<epoch_ms>.<logical>` or `<epoch_secs>-<logical>`).
/// Returns `None` if no valid timestamp is present (or if the event timestamp is in the future).
fn extract_event_age_secs(msg: &BrokerMessage, payload_ref: Option<&serde_json::Value>) -> Option<u64> {
    let now_secs = chrono::Utc::now().timestamp();
    if now_secs <= 0 {
        return None;
    }

    // 1. Check RFC 3339 timestamps in CloudEvents header or payload
    let rfc3339_candidates = [
        msg.headers.get("ce-time").map(String::as_str),
        payload_ref.and_then(|v| v.get("time").and_then(|t| t.as_str())),
        payload_ref.and_then(|v| v.get("timestamp").and_then(|t| t.as_str())),
        payload_ref.and_then(|v| v.get("createdAt").and_then(|t| t.as_str())),
        payload_ref.and_then(|v| v.pointer("/request/timestamp").and_then(|t| t.as_str())),
    ];
    for candidate in rfc3339_candidates.into_iter().flatten() {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(candidate.trim()) {
            let diff = now_secs - dt.timestamp();
            return Some(diff.max(0) as u64);
        }
    }

    // 2. Check HLC timestamp (`<epoch_ms>.<logical>`, `<epoch_ms>-<logical>`, or `<epoch_secs>-<logical>`)
    let hlc_candidates = [
        msg.cloudevent_hlc(),
        payload_ref.and_then(|v| v.get("hlc").and_then(|h| h.as_str())),
        payload_ref.and_then(|v| v.pointer("/request/hlc").and_then(|h| h.as_str())),
    ];
    for hlc in hlc_candidates.into_iter().flatten() {
        let prefix = hlc.trim().split(['.', '-', ':']).next().unwrap_or("");
        if let Ok(raw_ts) = prefix.parse::<i64>() {
            let event_secs = if raw_ts > 100_000_000_000 {
                raw_ts / 1000 // milliseconds
            } else if raw_ts > 1_000_000_000 {
                raw_ts // seconds
            } else {
                continue;
            };
            let diff = now_secs - event_secs;
            return Some(diff.max(0) as u64);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_cloudevent_headers_resolution() {
        let mut headers = HashMap::new();
        headers.insert("ce-id".to_string(), "019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e".to_string());
        headers.insert("ce-type".to_string(), "io.spectragql.command.recordvote".to_string());
        headers.insert("ce-hlc".to_string(), "1727993730-0001".to_string());
        headers.insert("ce-operation".to_string(), "recordVote".to_string());

        let msg = BrokerMessage::new(
            "fallback-id".to_string(),
            "commands.recordVote".to_string(),
            br#"{"data":{"variables":{"candidateId":"42"}}}"#.to_vec(),
        ).with_headers(headers);

        assert_eq!(msg.cloudevent_id(), Some("019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e"));
        assert_eq!(msg.cloudevent_type(), Some("io.spectragql.command.recordvote"));
        assert_eq!(msg.cloudevent_hlc(), Some("1727993730-0001"));
        assert_eq!(msg.cloudevent_operation(), Some("recordVote"));
    }

    #[test]
    fn test_cloudevent_structured_envelope_resolution() {
        let payload = serde_json::json!({
            "specversion": "1.0",
            "id": "019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e",
            "source": "/spectragql",
            "type": "io.spectragql.command.recordvote",
            "time": "2026-10-03T22:15:30Z",
            "hlc": "1727993730-0001",
            "operation": "recordVote",
            "data": {
                "variables": { "candidateId": "cand-42" }
            }
        });

        let msg = BrokerMessage::new(
            "fallback-id".to_string(),
            "commands.recordVote".to_string(),
            serde_json::to_vec(&payload).unwrap(),
        );

        let val: serde_json::Value = serde_json::from_slice(&msg.payload).unwrap();
        assert_eq!(val.pointer("/id").unwrap(), "019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e");
        assert_eq!(val.pointer("/hlc").unwrap(), "1727993730-0001");
        assert_eq!(val.pointer("/operation").unwrap(), "recordVote");
        assert_eq!(val.pointer("/data/variables/candidateId").unwrap(), "cand-42");
    }

    #[test]
    fn test_extract_event_age_secs_detects_stale_rfc3339_and_hlc() {
        let old_dt = chrono::Utc::now() - chrono::Duration::seconds(3600);
        let payload_rfc = serde_json::json!({
            "time": old_dt.to_rfc3339(),
            "email": "user@example.com"
        });
        let msg_rfc = BrokerMessage::new(
            "id-1".to_string(),
            "mutation.requestmagiclink".to_string(),
            serde_json::to_vec(&payload_rfc).unwrap(),
        );
        let age = extract_event_age_secs(&msg_rfc, Some(&payload_rfc)).unwrap();
        assert!(age >= 3595 && age <= 3610, "expected ~3600s age, got {}", age);

        let old_ms = (chrono::Utc::now().timestamp_millis()) - (1800 * 1000);
        let payload_hlc = serde_json::json!({
            "hlc": format!("{}.000001", old_ms),
            "email": "user@example.com"
        });
        let msg_hlc = BrokerMessage::new(
            "id-2".to_string(),
            "mutation.requestmagiclink".to_string(),
            serde_json::to_vec(&payload_hlc).unwrap(),
        );
        let age_hlc = extract_event_age_secs(&msg_hlc, Some(&payload_hlc)).unwrap();
        assert!(age_hlc >= 1795 && age_hlc <= 1810, "expected ~1800s age, got {}", age_hlc);
    }
}

