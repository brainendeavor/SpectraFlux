use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use crate::storage::FluxStorage;
use super::redact::{current_unix_ms, sanitize_trace, TracePayloadMode};

/// Low-level span capturing a synchronous or asynchronous host capability execution
/// during a fluxcell step (e.g. database query, checkpoint save/get, or KV store operation).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostCallSpan {
    pub call_type: String,       // "checkpoint:get", "checkpoint:save", "db:query", "db:execute", "db:commit", "db:rollback", "kv:get", "kv:set", "kv:delete"
    pub target: String,          // Key name or SQL table/statement
    pub duration_us: u64,        // Microseconds elapsed
    pub status: String,          // "ok", "hit", "miss", "error"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Execution span of an individual fluxcell invoked during the mutation event lifecycle.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FluxcellStepSpan {
    pub fluxcell_name: String,
    pub topic: String,
    pub function_name: String,
    pub start_time: String,
    pub duration_ms: f64,
    pub status: String,          // "ok", "error", "dead_letter", "skipped"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_preview: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_preview: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub host_calls: Vec<HostCallSpan>,
}

fn default_queue_ingress() -> String {
    "QUEUE".to_string()
}

/// End-to-end domain mutation trace scoping input, cross-fluxcell execution DAG,
/// host calls, and terminal output by the gateway's monotonic UUIDv7 command ID and HLC.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainOperationTrace {
    pub command_id: String,      // Monotonic UUIDv7 from SpectraGQL
    pub hlc: String,             // Hybrid Logical Clock timestamp
    pub topic: String,           // Event topic e.g. "mutation.orders.createOrder" or "http:POST /orders/mutate"
    pub operation_name: String,  // Operation name e.g. "createInterview"
    #[serde(default = "default_queue_ingress")]
    pub ingress: String,         // "HTTP" or "QUEUE"
    pub worker_id: String,       // Worker chassis ID
    pub status: String,          // "completed", "failed", "dlq"
    pub total_duration_ms: f64,
    pub started_at: String,
    pub completed_at: String,
    pub initial_input: serde_json::Value,
    pub steps: Vec<FluxcellStepSpan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_output: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Compact overview summary of a domain trace for rapid tabular indexing.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentTraceSummary {
    pub command_id: String,
    pub hlc: String,
    pub topic: String,
    pub operation_name: String,
    #[serde(default = "default_queue_ingress")]
    pub ingress: String,
    pub status: String,
    pub total_duration_ms: f64,
    pub started_at: String,
    pub step_count: usize,
    pub host_call_count: usize,
}

impl From<&DomainOperationTrace> for RecentTraceSummary {
    fn from(t: &DomainOperationTrace) -> Self {
        let host_call_count = t.steps.iter().map(|s| s.host_calls.len()).sum();
        Self {
            command_id: t.command_id.clone(),
            hlc: t.hlc.clone(),
            topic: t.topic.clone(),
            operation_name: t.operation_name.clone(),
            ingress: t.ingress.clone(),
            status: t.status.clone(),
            total_duration_ms: t.total_duration_ms,
            started_at: t.started_at.clone(),
            step_count: t.steps.len(),
            host_call_count,
        }
    }
}

/// Durable, storage-backed domain trace store using FluxStorage (Kevy or Redis).
pub struct DomainTraceStorage {
    storage: Arc<dyn FluxStorage>,
    in_memory_recent: std::sync::RwLock<std::collections::VecDeque<RecentTraceSummary>>,
    in_memory_traces: std::sync::RwLock<std::collections::HashMap<String, DomainOperationTrace>>,
    max_recent: usize,
    default_payload_mode: TracePayloadMode,
    max_payload_mode: TracePayloadMode,
    payload_mode: Arc<AtomicU8>,
    payload_mode_revert_at_ms: Arc<AtomicU64>,
}

impl DomainTraceStorage {
    pub fn new(storage: Arc<dyn FluxStorage>) -> Self {
        Self::new_with_modes(storage, TracePayloadMode::Safe, TracePayloadMode::Raw)
    }

    pub fn new_with_modes(
        storage: Arc<dyn FluxStorage>,
        configured_mode: TracePayloadMode,
        max_mode: TracePayloadMode,
    ) -> Self {
        let default_mode = if configured_mode > max_mode {
            log::warn!(
                "telemetry.trace_payload_mode ({:?}) exceeds max_trace_payload_mode ({:?}); clamping to {:?}",
                configured_mode,
                max_mode,
                max_mode
            );
            max_mode
        } else {
            configured_mode
        };
        Self {
            storage,
            in_memory_recent: std::sync::RwLock::new(std::collections::VecDeque::with_capacity(200)),
            in_memory_traces: std::sync::RwLock::new(std::collections::HashMap::with_capacity(200)),
            max_recent: 200,
            default_payload_mode: default_mode,
            max_payload_mode: max_mode,
            payload_mode: Arc::new(AtomicU8::new(default_mode.to_u8())),
            payload_mode_revert_at_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn default_payload_mode(&self) -> TracePayloadMode {
        self.default_payload_mode
    }

    pub fn max_payload_mode(&self) -> TracePayloadMode {
        self.max_payload_mode
    }

    pub fn payload_mode(&self) -> TracePayloadMode {
        self.payload_mode_at(current_unix_ms())
    }

    pub(crate) fn payload_mode_at(&self, now_ms: u64) -> TracePayloadMode {
        let revert_at = self.payload_mode_revert_at_ms.load(Ordering::Relaxed);
        if revert_at > 0 && now_ms >= revert_at {
            if self
                .payload_mode_revert_at_ms
                .compare_exchange(revert_at, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let prev = TracePayloadMode::from_u8(
                    self.payload_mode
                        .swap(self.default_payload_mode.to_u8(), Ordering::AcqRel),
                );
                if prev != self.default_payload_mode {
                    log::info!(
                        "Auto-reverted telemetry.trace_payload_mode from {:?} back to {:?}",
                        prev,
                        self.default_payload_mode
                    );
                }
            }
        }
        TracePayloadMode::from_u8(self.payload_mode.load(Ordering::Relaxed))
    }

    pub fn payload_mode_revert_at_ms(&self) -> Option<u64> {
        let _ = self.payload_mode();
        let ts = self.payload_mode_revert_at_ms.load(Ordering::Relaxed);
        if ts > 0 { Some(ts) } else { None }
    }

    pub fn set_payload_mode(
        &self,
        mode: TracePayloadMode,
        duration_secs: Option<u64>,
    ) -> std::result::Result<(TracePayloadMode, Option<u64>), &'static str> {
        self.set_payload_mode_at(mode, duration_secs, current_unix_ms())
    }

    pub(crate) fn set_payload_mode_at(
        &self,
        mode: TracePayloadMode,
        duration_secs: Option<u64>,
        now_ms: u64,
    ) -> std::result::Result<(TracePayloadMode, Option<u64>), &'static str> {
        if mode > self.max_payload_mode {
            return Err("Requested trace_payload_mode exceeds configured telemetry.max_trace_payload_mode ceiling");
        }
        let prev = self.payload_mode_at(now_ms);
        let revert_at = match duration_secs {
            Some(secs) if secs > 0 && mode != self.default_payload_mode => {
                Some(now_ms.saturating_add(secs.saturating_mul(1000)))
            }
            _ => None,
        };
        self.payload_mode.store(mode.to_u8(), Ordering::Release);
        self.payload_mode_revert_at_ms
            .store(revert_at.unwrap_or(0), Ordering::Release);
        Ok((prev, revert_at))
    }

    pub async fn record_trace(&self, trace: &DomainOperationTrace) -> Result<()> {
        let active_mode = self.payload_mode();
        let sanitized = sanitize_trace(trace, active_mode);
        let json_str = serde_json::to_string(&sanitized)?;
        let key = format!("trace:{}", sanitized.command_id);

        // 24h TTL (86400 seconds) in FluxStorage
        let _ = self.storage.set(&key, &json_str, 86400).await;

        let summary = RecentTraceSummary::from(&sanitized);

        // Update in-memory fast lookup cache
        {
            let mut recent = self.in_memory_recent.write().unwrap_or_else(|e| e.into_inner());
            recent.retain(|r| r.command_id != sanitized.command_id);
            recent.push_front(summary.clone());
            while recent.len() > self.max_recent {
                let popped = recent.pop_back();
                if let Some(p) = popped {
                    let mut traces = self.in_memory_traces.write().unwrap_or_else(|e| e.into_inner());
                    traces.remove(&p.command_id);
                }
            }
            let mut traces = self.in_memory_traces.write().unwrap_or_else(|e| e.into_inner());
            traces.insert(sanitized.command_id.clone(), sanitized);
        }

        // Persist recent index to FluxStorage
        let recent_vec: Vec<RecentTraceSummary> = {
            self.in_memory_recent.read().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
        };
        if let Ok(idx_json) = serde_json::to_string(&recent_vec) {
            let _ = self.storage.set("traces:recent_index", &idx_json, 86400).await;
        }

        Ok(())
    }

    pub async fn get_trace(&self, command_id: &str) -> Result<Option<DomainOperationTrace>> {
        let active_mode = self.payload_mode();
        // Fast path: in-memory cache (apply active_mode retroactively on read)
        {
            let traces = self.in_memory_traces.read().unwrap_or_else(|e| e.into_inner());
            if let Some(t) = traces.get(command_id) {
                return Ok(Some(sanitize_trace(t, active_mode)));
            }
        }

        // Fallback: load from FluxStorage
        let key = format!("trace:{}", command_id);
        if let Some(raw_json) = self.storage.get(&key).await? {
            if let Ok(trace) = serde_json::from_str::<DomainOperationTrace>(&raw_json) {
                let mut traces = self.in_memory_traces.write().unwrap_or_else(|e| e.into_inner());
                traces.insert(command_id.to_string(), trace.clone());
                return Ok(Some(sanitize_trace(&trace, active_mode)));
            }
        }

        Ok(None)
    }

    pub async fn list_recent_traces(&self, limit: usize) -> Result<Vec<RecentTraceSummary>> {
        // Fast path: in-memory list if populated
        let in_mem: Vec<RecentTraceSummary> = {
            let recent = self.in_memory_recent.read().unwrap_or_else(|e| e.into_inner());
            recent.iter().take(limit).cloned().collect()
        };
        if !in_mem.is_empty() {
            return Ok(in_mem);
        }

        // Fallback: load index from storage
        if let Some(raw_json) = self.storage.get("traces:recent_index").await? {
            if let Ok(list) = serde_json::from_str::<Vec<RecentTraceSummary>>(&raw_json) {
                let mut recent = self.in_memory_recent.write().unwrap_or_else(|e| e.into_inner());
                *recent = list.clone().into();
                return Ok(list.into_iter().take(limit).collect());
            }
        }

        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::KevyStorage;

    #[tokio::test]
    async fn test_domain_trace_storage_record_and_get() {
        let storage = Arc::new(KevyStorage::new_in_memory().unwrap());
        let trace_store = DomainTraceStorage::new(storage);

        let trace = DomainOperationTrace {
            command_id: "018f3a2b-7c4d-7a8e-9012-3456789abcde".to_string(),
            hlc: "1710600000000:1".to_string(),
            topic: "mutation.orders.createOrder".to_string(),
            operation_name: "createOrder".to_string(),
            ingress: "QUEUE".to_string(),
            worker_id: "spectra-flux-worker-1".to_string(),
            status: "completed".to_string(),
            total_duration_ms: 12.45,
            started_at: "2026-09-16T12:00:00Z".to_string(),
            completed_at: "2026-09-16T12:00:00.012Z".to_string(),
            initial_input: serde_json::json!({ "orderId": "ord-42", "customerId": "cust-101" }),
            steps: vec![
                FluxcellStepSpan {
                    fluxcell_name: "order-orchestrator".to_string(),
                    topic: "mutation.orders.createOrder".to_string(),
                    function_name: "handle_event".to_string(),
                    start_time: "2026-09-16T12:00:00.001Z".to_string(),
                    duration_ms: 8.2,
                    status: "ok".to_string(),
                    input_preview: Some(serde_json::json!({ "orderId": "ord-42" })),
                    output_preview: Some(serde_json::json!({ "interviewId": "int-99" })),
                    error: None,
                    host_calls: vec![
                        HostCallSpan {
                            call_type: "db:query".to_string(),
                            target: "SELECT * FROM candidates WHERE id = $1".to_string(),
                            duration_us: 1250,
                            status: "ok".to_string(),
                            detail: Some("rows: 1".to_string()),
                        },
                        HostCallSpan {
                            call_type: "checkpoint:save".to_string(),
                            target: "chk:018f3a2b-7c4d-7a8e-9012-3456789abcde:reserve_slot".to_string(),
                            duration_us: 340,
                            status: "ok".to_string(),
                            detail: Some("ttl: 86400s".to_string()),
                        },
                    ],
                }
            ],
            terminal_output: Some(serde_json::json!({ "status": "scheduled", "interviewId": "int-99" })),
            error: None,
        };

        trace_store.record_trace(&trace).await.unwrap();

        // Retrieve full trace
        let fetched = trace_store.get_trace("018f3a2b-7c4d-7a8e-9012-3456789abcde").await.unwrap().expect("trace should exist");
        assert_eq!(fetched.command_id, trace.command_id);
        assert_eq!(fetched.operation_name, "createOrder");
        assert_eq!(fetched.steps.len(), 1);
        assert_eq!(fetched.steps[0].host_calls.len(), 2);
        assert_eq!(fetched.steps[0].host_calls[0].call_type, "db:query");

        // Retrieve summary list
        let summaries = trace_store.list_recent_traces(10).await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].command_id, trace.command_id);
        assert_eq!(summaries[0].step_count, 1);
        assert_eq!(summaries[0].host_call_count, 2);
    }

    #[tokio::test]
    async fn test_trace_payload_redaction_ceiling_auto_revert_and_retroactive_read() {
        let storage = Arc::new(KevyStorage::new_in_memory().unwrap());
        let trace_store = DomainTraceStorage::new_with_modes(
            storage,
            TracePayloadMode::Raw,
            TracePayloadMode::Raw,
        );

        let trace = DomainOperationTrace {
            command_id: "0191f6a1-auth-7000-8000-000000000001".to_string(),
            hlc: "1710600000000:1".to_string(),
            topic: "http:/authn/login".to_string(),
            operation_name: "POST /authn/login".to_string(),
            ingress: "HTTP".to_string(),
            worker_id: "chassis-http".to_string(),
            status: "completed".to_string(),
            total_duration_ms: 4.5,
            started_at: "2026-09-16T12:00:00Z".to_string(),
            completed_at: "2026-09-16T12:00:00.004Z".to_string(),
            initial_input: serde_json::json!({
                "email": "alice@example.com",
                "password": "SuperSecretPassword!",
                "tenant": "demo"
            }),
            steps: vec![FluxcellStepSpan {
                fluxcell_name: "authn".to_string(),
                topic: "http:/authn/login".to_string(),
                function_name: "handle_http".to_string(),
                start_time: "2026-09-16T12:00:00Z".to_string(),
                duration_ms: 4.0,
                status: "ok".to_string(),
                input_preview: Some(serde_json::json!({
                    "email": "alice@example.com",
                    "password": "SuperSecretPassword!"
                })),
                output_preview: Some(serde_json::json!({
                    "access_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
                    "ok": true
                })),
                error: None,
                host_calls: vec![],
            }],
            terminal_output: Some(serde_json::json!({
                "access_token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
                "ok": true
            })),
            error: None,
        };

        // Recorded while in Raw mode
        trace_store.record_trace(&trace).await.unwrap();
        let raw_fetch = trace_store.get_trace(&trace.command_id).await.unwrap().unwrap();
        assert_eq!(raw_fetch.initial_input["password"], serde_json::json!("SuperSecretPassword!"));

        // Dial down to Safe mode: already-recorded trace MUST be retroactively redacted on read
        let _ = trace_store.set_payload_mode(TracePayloadMode::Safe, None).unwrap();
        let safe_fetch = trace_store.get_trace(&trace.command_id).await.unwrap().unwrap();
        assert_eq!(safe_fetch.initial_input["password"], serde_json::json!("[REDACTED:sensitive]"));
        assert_eq!(safe_fetch.initial_input["email"], serde_json::json!("[REDACTED:text]"));
        assert_eq!(safe_fetch.initial_input["tenant"], serde_json::json!("demo"));
        assert_eq!(
            safe_fetch.terminal_output.as_ref().unwrap()["access_token"],
            serde_json::json!("[REDACTED:sensitive]")
        );
        assert_eq!(
            safe_fetch.steps[0].input_preview.as_ref().unwrap()["password"],
            serde_json::json!("[REDACTED:sensitive]")
        );

        // Dial down to None mode: payloads omitted on read
        let _ = trace_store.set_payload_mode(TracePayloadMode::None, None).unwrap();
        let none_fetch = trace_store.get_trace(&trace.command_id).await.unwrap().unwrap();
        assert_eq!(none_fetch.initial_input, serde_json::Value::Null);
        assert!(none_fetch.terminal_output.is_none());
        assert!(none_fetch.steps[0].input_preview.is_none());

        // Ceiling & auto-revert check
        let storage2 = Arc::new(KevyStorage::new_in_memory().unwrap());
        let capped = DomainTraceStorage::new_with_modes(
            storage2,
            TracePayloadMode::Redacted,
            TracePayloadMode::Safe,
        );
        assert!(capped.set_payload_mode(TracePayloadMode::Raw, Some(60)).is_err());
        let (prev, rev) = capped
            .set_payload_mode_at(TracePayloadMode::Safe, Some(120), 2_000_000)
            .unwrap();
        assert_eq!(prev, TracePayloadMode::Redacted);
        assert_eq!(rev, Some(2_120_000));
        assert_eq!(capped.payload_mode_at(2_050_000), TracePayloadMode::Safe);
        assert_eq!(capped.payload_mode_at(2_120_000), TracePayloadMode::Redacted);
    }
}
