use arc_swap::ArcSwap;
use futures_util::StreamExt;
use spectra_flux::broker::{BrokerConsumerAdapter, BrokerRegistry, InMemoryBroker};
use spectra_flux::config::{FluxConfig, ServiceCircuitBreakerConfig, ServiceConfig, ServiceType};
use spectra_flux::dynamic_state::DynamicChassisState;
use spectra_flux::http::{self, FluxRouter};
use spectra_flux::services::{is_cloud_metadata_host, HealthState, ServiceRegistry, ServiceRequestEnvelope};
use spectra_flux::telemetry::TelemetryClient;
use spectra_flux::wasm::{FluxcellWasmConfig, WasmHost};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn spawn_mock_server() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _ = addr_tx.send(addr);

            loop {
                tokio::select! {
                    Ok((mut socket, _)) = listener.accept() => {
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            if let Ok(n) = socket.read(&mut buf).await {
                                if n > 0 {
                                    let req_str = String::from_utf8_lossy(&buf[..n]);
                                    if req_str.starts_with("GET /v1/status") {
                                        let body = r#"{"status":"healthy"}"#;
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else if req_str.starts_with("POST /v1/charge") {
                                        let body = r#"{"charge_id":"ch_123"}"#;
                                        let resp = format!(
                                            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else if req_str.starts_with("PUT /v1/users/42") {
                                        let body = r#"{"updated":true}"#;
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else if req_str.starts_with("DELETE /v1/session") {
                                        let body = r#"{"deleted":true}"#;
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else if req_str.starts_with("PATCH /v1/profile") {
                                        let body = r#"{"patched":true}"#;
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else if req_str.starts_with("POST /graphql") {
                                        let body = if req_str.contains("__typename") {
                                            r#"{"data":{"__typename":"Query"}}"#
                                        } else {
                                            r#"{"data":{"recordVote":{"id":"v_99","status":"accepted"}}}"#
                                        };
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else if req_str.starts_with("GET /health") {
                                        let body = r#"{"status":"ok"}"#;
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else if req_str.starts_with("GET /.well-known/apollo/server-health") {
                                        let body = r#"{"status":"pass"}"#;
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else if req_str.starts_with("GET /v1/error500") {
                                        let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror";
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else if req_str.to_lowercase().contains("authorization: bearer secret_token_123") {
                                        let body = r#"{"auth":"verified"}"#;
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    } else {
                                        let body = r#"{"default":true}"#;
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(), body
                                        );
                                        let _ = socket.write_all(resp.as_bytes()).await;
                                    }
                                }
                            }
                        });
                    }
                    _ = &mut shutdown_rx => {
                        break;
                    }
                }
            }
        });
    });

    let addr = addr_rx.recv().unwrap();
    (addr, shutdown_tx)
}

#[tokio::test]
async fn test_service_registry_all_verbs_and_auth() {
    let (addr, _shutdown) = spawn_mock_server();
    unsafe {
        std::env::set_var("TEST_BILLING_TOKEN", "secret_token_123");
    }

    let mut services = HashMap::new();
    services.insert(
        "billing".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr),
            service_type: ServiceType::Rest,
            timeout_ms: 3000,
            headers: HashMap::from([("X-App".to_string(), "spectraflux".to_string())]),
            auth_token_env: Some("TEST_BILLING_TOKEN".to_string()),
            circuit_breaker: None,
            ..Default::default()
        },
    );

    let registry = ServiceRegistry::from_config(&services).unwrap();

    // GET
    let resp = registry
        .call(&ServiceRequestEnvelope {
            service: "billing".to_string(),
            method: "GET".to_string(),
            path: "/v1/status".to_string(),
            headers: vec![],
            body: None,
        })
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("healthy"));

    // POST
    let resp = registry
        .call(&ServiceRequestEnvelope {
            service: "billing".to_string(),
            method: "POST".to_string(),
            path: "/v1/charge".to_string(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: Some(r#"{"amount":100}"#.to_string()),
        })
        .await
        .unwrap();
    assert_eq!(resp.status, 201);
    assert!(resp.body.contains("ch_123"));

    // PUT
    let resp = registry
        .call(&ServiceRequestEnvelope {
            service: "billing".to_string(),
            method: "PUT".to_string(),
            path: "/v1/users/42".to_string(),
            headers: vec![],
            body: Some(r#"{"name":"Alice"}"#.to_string()),
        })
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("updated"));

    // DELETE
    let resp = registry
        .call(&ServiceRequestEnvelope {
            service: "billing".to_string(),
            method: "DELETE".to_string(),
            path: "/v1/session".to_string(),
            headers: vec![],
            body: None,
        })
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("deleted"));

    // PATCH
    let resp = registry
        .call(&ServiceRequestEnvelope {
            service: "billing".to_string(),
            method: "PATCH".to_string(),
            path: "/v1/profile".to_string(),
            headers: vec![],
            body: Some(r#"{"bio":"Engineer"}"#.to_string()),
        })
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("patched"));

    // Auth Token Verification
    let resp = registry
        .call(&ServiceRequestEnvelope {
            service: "billing".to_string(),
            method: "GET".to_string(),
            path: "/v1/check-auth".to_string(),
            headers: vec![],
            body: None,
        })
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("verified"));
}

#[tokio::test]
async fn test_service_circuit_breaker_tripping() {
    let (addr, _shutdown) = spawn_mock_server();

    let mut services = HashMap::new();
    services.insert(
        "flaky_service".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr),
            service_type: ServiceType::Rest,
            timeout_ms: 2000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: Some(ServiceCircuitBreakerConfig {
                consecutive_failure_threshold: 3,
                cooloff_duration_ms: 5000,
            }),
            ..Default::default()
        },
    );

    let registry = ServiceRegistry::from_config(&services).unwrap();

    let err_req = ServiceRequestEnvelope {
        service: "flaky_service".to_string(),
        method: "GET".to_string(),
        path: "/v1/error500".to_string(),
        headers: vec![],
        body: None,
    };

    // 3 consecutive 500 errors
    for _ in 0..3 {
        let resp = registry.call(&err_req).await.unwrap();
        assert_eq!(resp.status, 500);
    }

    // 4th call must be blocked by the circuit breaker immediately
    let res = registry.call(&err_req).await;
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("Circuit breaker is OPEN"));
}

#[tokio::test]
async fn test_ssrf_metadata_protection() {
    let mut services = HashMap::new();
    services.insert(
        "evil_metadata".to_string(),
        ServiceConfig {
            url: "http://169.254.169.254".to_string(),
            service_type: ServiceType::Rest,
            timeout_ms: 1000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            ..Default::default()
        },
    );

    let registry = ServiceRegistry::from_config(&services).unwrap();
    let res = registry
        .call(&ServiceRequestEnvelope {
            service: "evil_metadata".to_string(),
            method: "GET".to_string(),
            path: "/latest/meta-data".to_string(),
            headers: vec![],
            body: None,
        })
        .await;

    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("cloud metadata"));
}

#[test]
fn test_cloud_metadata_patterns() {
    assert!(is_cloud_metadata_host("169.254.169.254"));
    assert!(is_cloud_metadata_host("169.254.10.20"));
    assert!(is_cloud_metadata_host("metadata.google.internal"));
    assert!(is_cloud_metadata_host("fd00:ec2::254"));
    assert!(!is_cloud_metadata_host("api.stripe.com"));
    assert!(!is_cloud_metadata_host("billing.railway.internal"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wasm_host_service_and_config_bindings() {
    let (addr, _shutdown) = spawn_mock_server();

    let mut cfg = FluxConfig::default_local();
    cfg.config.insert("environment".to_string(), "staging".to_string());
    cfg.config.insert("page_size".to_string(), "25".to_string());
    cfg.services.insert(
        "billing".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr),
            service_type: ServiceType::Rest,
            timeout_ms: 3000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            ..Default::default()
        },
    );

    let dynamic_state = Arc::new(ArcSwap::new(Arc::new(
        DynamicChassisState::new(cfg, String::new(), "test.toml".to_string(), 1),
    )));

    let wasm_host = Arc::new(
        WasmHost::new(5, None)
            .unwrap()
            .with_dynamic_state(Some(dynamic_state.clone())),
    );

    // WAT fluxcell that tests:
    // 1. host_config.get("environment") -> returns "staging"
    // 2. host_service.call(...) to "billing" -> returns status 200
    let wat_code = r#"
    (module
      (import "host_config" "get" (func $get_config (param i32 i32) (result i64)))
      (import "host_service" "call" (func $call_service (param i32 i32) (result i64)))
      (memory (export "memory") 1)

      (global $heap (mut i32) (i32.const 1024))

      (data (i32.const 100) "environment")
      (data (i32.const 200) "{\"service\":\"billing\",\"method\":\"GET\",\"path\":\"/v1/status\",\"headers\":[]}")

      (func (export "allocate") (param $len i32) (result i32)
        (local $ptr i32)
        (local.set $ptr (global.get $heap))
        (global.set $heap (i32.add (local.get $ptr) (local.get $len)))
        (local.get $ptr)
      )
      (func (export "deallocate") (param i32 i32))

      (func (export "handle_event") (param i32 i32) (result i64)
        ;; Call host_config.get("environment") (ptr=100, len=11)
        (call $get_config (i32.const 100) (i32.const 11))
        drop

        ;; Call host_service.call(...) (ptr=200, len=69)
        ;; Result packed pointer is returned directly
        (call $call_service (i32.const 200) (i32.const 69))
      )
    )
    "#;

    let cell_cfg = FluxcellWasmConfig {
        timeout_ms: 5000,
        ..Default::default()
    };

    wasm_host.register_wat("test-service-cell", wat_code, cell_cfg).unwrap();

    let event_payload = serde_json::json!({
        "event_id": "evt-1",
        "topic": "test",
        "payload": {}
    });
    let result = wasm_host
        .invoke_event("test-service-cell", &event_payload)
        .unwrap();

    assert!(result.get("ok").is_some());
    assert_eq!(result["ok"]["status"], 200);
    let body_str = result["ok"]["body"].as_str().unwrap();
    assert!(body_str.contains("healthy"));
}

#[tokio::test]
async fn test_broker_registry_multi_queue_dispatch() {
    let (primary, _) = InMemoryBroker::new(10);
    let (secondary, _) = InMemoryBroker::new(10);

    let primary_arc = Arc::new(primary);
    let secondary_arc = Arc::new(secondary);

    let mut stream1 = primary_arc
        .subscribe(&["orders.created".to_string()], "g1")
        .await
        .unwrap();
    let mut stream2 = secondary_arc
        .subscribe(&["events.audit".to_string()], "g2")
        .await
        .unwrap();

    let mut registry = BrokerRegistry::new();
    registry.register("default", primary_arc, true);
    registry.register("analytics_kafka", secondary_arc, false);

    assert_eq!(registry.list(), vec!["analytics_kafka".to_string(), "default".to_string()]);

    // Publish to default
    registry.publish("orders.created", b"order_data").await.unwrap();
    let msg1 = stream1.next().await.unwrap();
    assert_eq!(msg1.topic, "orders.created");
    assert_eq!(msg1.payload, b"order_data");

    // Publish to secondary broker
    registry.publish_to("analytics_kafka", "events.audit", b"audit_data").await.unwrap();
    let msg2 = stream2.next().await.unwrap();
    assert_eq!(msg2.topic, "events.audit");
    assert_eq!(msg2.payload, b"audit_data");
}

#[tokio::test]
async fn test_zero_downtime_hot_reloading() {
    let (addr1, _shutdown1) = spawn_mock_server();
    let (addr2, _shutdown2) = spawn_mock_server();

    // Initial state points to server 1
    let mut cfg1 = FluxConfig::default_local();
    cfg1.services.insert(
        "billing".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr1),
            service_type: ServiceType::Rest,
            timeout_ms: 3000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            ..Default::default()
        },
    );

    let dynamic_state = Arc::new(ArcSwap::new(Arc::new(
        DynamicChassisState::new(cfg1, String::new(), "test.toml".to_string(), 1),
    )));

    // Verify initial state
    let cur = dynamic_state.load();
    let svc = cur.service_registry.get("billing").unwrap();
    assert_eq!(svc.config.url, format!("http://{}", addr1));

    // Hot-reload to server 2 without restarting chassis!
    let mut cfg2 = FluxConfig::default_local();
    cfg2.services.insert(
        "billing".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr2),
            service_type: ServiceType::Rest,
            timeout_ms: 3000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            ..Default::default()
        },
    );

    let new_state = DynamicChassisState::new(cfg2, String::new(), "test.toml".to_string(), 2);
    dynamic_state.store(Arc::new(new_state));

    // Next request immediately points to server 2
    let updated = dynamic_state.load();
    let updated_svc = updated.service_registry.get("billing").unwrap();
    assert_eq!(updated_svc.config.url, format!("http://{}", addr2));
    assert_eq!(updated.version, 2);
}

#[tokio::test]
async fn test_service_health_check_probes_rest_and_graphql() {
    let (addr, _shutdown) = spawn_mock_server();

    let mut services = HashMap::new();

    // 1. REST with custom path
    services.insert(
        "billing_custom".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr),
            service_type: ServiceType::Rest,
            timeout_ms: 2000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            health_check_path: Some("/v1/status".to_string()),
            health_check_query: None,
        },
    );

    // 2. REST with default path (/health)
    services.insert(
        "rest_default".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr),
            service_type: ServiceType::Rest,
            timeout_ms: 2000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            health_check_path: None,
            health_check_query: None,
        },
    );

    // 3. GraphQL standard query probe ({ __typename })
    services.insert(
        "graphql_standard".to_string(),
        ServiceConfig {
            url: format!("http://{}/graphql", addr),
            service_type: ServiceType::Gql,
            timeout_ms: 2000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            health_check_path: None,
            health_check_query: None,
        },
    );

    // 4. GraphQL dedicated path probe
    services.insert(
        "graphql_path".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr),
            service_type: ServiceType::Gql,
            timeout_ms: 2000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            health_check_path: Some("/.well-known/apollo/server-health".to_string()),
            health_check_query: None,
        },
    );

    // 5. Unhealthy service (500 error)
    services.insert(
        "flaky_backend".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr),
            service_type: ServiceType::Rest,
            timeout_ms: 2000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            health_check_path: Some("/v1/error500".to_string()),
            health_check_query: None,
        },
    );

    // 6. SSRF cloud metadata
    services.insert(
        "evil_probe".to_string(),
        ServiceConfig {
            url: "http://169.254.169.254".to_string(),
            service_type: ServiceType::Rest,
            timeout_ms: 1000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            health_check_path: Some("/latest/meta-data".to_string()),
            health_check_query: None,
        },
    );

    let registry = ServiceRegistry::from_config(&services).unwrap();

    // Verify individual health checks
    let r1 = registry.check_service_health("billing_custom").await.unwrap();
    assert_eq!(r1.status, HealthState::Healthy);
    assert_eq!(r1.http_status, Some(200));
    assert!(r1.endpoint.ends_with("/v1/status"));

    let r2 = registry.check_service_health("rest_default").await.unwrap();
    assert_eq!(r2.status, HealthState::Healthy);
    assert_eq!(r2.http_status, Some(200));
    assert!(r2.endpoint.ends_with("/health"));

    let r3 = registry.check_service_health("graphql_standard").await.unwrap();
    assert_eq!(r3.status, HealthState::Healthy);
    assert_eq!(r3.http_status, Some(200));
    assert_eq!(r3.endpoint, format!("http://{}/graphql", addr));

    let r4 = registry.check_service_health("graphql_path").await.unwrap();
    assert_eq!(r4.status, HealthState::Healthy);
    assert_eq!(r4.http_status, Some(200));
    assert!(r4.endpoint.ends_with("/.well-known/apollo/server-health"));

    let r5 = registry.check_service_health("flaky_backend").await.unwrap();
    assert_eq!(r5.status, HealthState::Unhealthy);
    assert_eq!(r5.http_status, Some(500));

    let r6 = registry.check_service_health("evil_probe").await.unwrap();
    assert_eq!(r6.status, HealthState::Unhealthy);
    assert!(r6.error.unwrap().contains("cloud metadata"));

    // Verify aggregated check_all_health
    let all = registry.check_all_health().await;
    assert_eq!(all.status, HealthState::Degraded);
    assert_eq!(all.total, 6);
    assert_eq!(all.healthy, 4);
    assert_eq!(all.services.len(), 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_service_health_http_endpoints_and_wasm_binding() {
    let (addr, _shutdown) = spawn_mock_server();

    let mut cfg = FluxConfig::default_local();
    cfg.services.insert(
        "billing".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr),
            service_type: ServiceType::Rest,
            timeout_ms: 3000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: None,
            health_check_path: Some("/v1/status".to_string()),
            health_check_query: None,
        },
    );

    let dynamic_state = Arc::new(ArcSwap::new(Arc::new(
        DynamicChassisState::new(cfg, String::new(), "test.toml".to_string(), 1),
    )));

    let admin_token = "test-service-health-admin-token";
    unsafe { std::env::set_var("FLUX_ADMIN_TOKEN", admin_token); }

    // 1. Test HTTP GET /_flux/services/health
    let req = hyper::Request::builder()
        .method("GET")
        .uri("/_flux/services/health")
        .header("authorization", format!("Bearer {}", admin_token))
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();

    let router = Arc::new(arc_swap::ArcSwap::from_pointee(FluxRouter::new()));
    let telemetry = Arc::new(TelemetryClient::new(
        "test-worker".to_string(),
        "in_memory".to_string(),
        None,
        100,
    ));
    let wasm_host = Arc::new(
        WasmHost::new(5, None)
            .unwrap()
            .with_dynamic_state(Some(dynamic_state.clone())),
    );

    let resp = http::handle_request_with_dynamic_state(
        req,
        router.clone(),
        telemetry.clone(),
        wasm_host.clone(),
        None,
        None,
        None,
        Some(dynamic_state.clone()),
    )
    .await
    .unwrap();

    assert_eq!(resp.status(), hyper::StatusCode::OK);
    let body_bytes = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
    let report: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(report["status"], "healthy");
    assert_eq!(report["total"], 1);
    assert_eq!(report["healthy"], 1);
    assert_eq!(report["services"]["billing"]["status"], "healthy");

    // 2. Test HTTP GET /admin/api/v1/services/health/billing
    let req = hyper::Request::builder()
        .method("GET")
        .uri("/admin/api/v1/services/health/billing")
        .header("authorization", format!("Bearer {}", admin_token))
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();

    let resp = http::handle_request_with_dynamic_state(
        req,
        router.clone(),
        telemetry.clone(),
        wasm_host.clone(),
        None,
        None,
        None,
        Some(dynamic_state.clone()),
    )
    .await
    .unwrap();

    assert_eq!(resp.status(), hyper::StatusCode::OK);
    let body_bytes = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
    let single: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(single["name"], "billing");
    assert_eq!(single["status"], "healthy");

    // 3. Test HTTP GET /admin/api/v1/services/health/non-existent (404)
    let req = hyper::Request::builder()
        .method("GET")
        .uri("/admin/api/v1/services/health/non-existent")
        .header("authorization", format!("Bearer {}", admin_token))
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();

    let resp = http::handle_request_with_dynamic_state(
        req,
        router,
        telemetry,
        wasm_host.clone(),
        None,
        None,
        None,
        Some(dynamic_state.clone()),
    )
    .await
    .unwrap();

    assert_eq!(resp.status(), hyper::StatusCode::NOT_FOUND);

    // 4. Test WASM host host_service.check_health binding from WAT guest
    let wat_code = r#"
    (module
      (import "host_service" "check_health" (func $check_health (param i32 i32) (result i64)))
      (memory (export "memory") 1)

      (global $heap (mut i32) (i32.const 1024))
      (data (i32.const 100) "billing")

      (func (export "allocate") (param $len i32) (result i32)
        (local $ptr i32)
        (local.set $ptr (global.get $heap))
        (global.set $heap (i32.add (local.get $ptr) (local.get $len)))
        (local.get $ptr)
      )
      (func (export "deallocate") (param i32 i32))

      (func (export "handle_event") (param i32 i32) (result i64)
        ;; Call host_service.check_health("billing") (ptr=100, len=7)
        (call $check_health (i32.const 100) (i32.const 7))
      )
    )
    "#;

    let cell_cfg = FluxcellWasmConfig {
        timeout_ms: 5000,
        ..Default::default()
    };

    wasm_host.register_wat("test-health-cell", wat_code, cell_cfg).unwrap();

    let event_payload = serde_json::json!({
        "event_id": "evt-health-1",
        "topic": "test",
        "payload": {}
    });
    let result = wasm_host
        .invoke_event("test-health-cell", &event_payload)
        .unwrap();

    assert!(result.get("ok").is_some(), "Expected 'ok' in result: {:?}", result);
    assert_eq!(result["ok"]["status"], "healthy");
    assert_eq!(result["ok"]["name"], "billing");
}

#[tokio::test]
async fn test_service_circuit_breaker_active_healing_via_probe() {
    let (addr, _shutdown) = spawn_mock_server();

    let mut services = HashMap::new();
    services.insert(
        "healing_service".to_string(),
        ServiceConfig {
            url: format!("http://{}", addr),
            service_type: ServiceType::Rest,
            timeout_ms: 2000,
            headers: HashMap::new(),
            auth_token_env: None,
            circuit_breaker: Some(ServiceCircuitBreakerConfig {
                consecutive_failure_threshold: 2,
                cooloff_duration_ms: 60_000, // 60s cooloff so it won't heal naturally by time
            }),
            health_check_path: Some("/v1/status".to_string()),
            health_check_query: None,
        },
    );

    let registry = ServiceRegistry::from_config(&services).unwrap();

    let err_req = ServiceRequestEnvelope {
        service: "healing_service".to_string(),
        method: "GET".to_string(),
        path: "/v1/error500".to_string(),
        headers: vec![],
        body: None,
    };

    let ok_req = ServiceRequestEnvelope {
        service: "healing_service".to_string(),
        method: "GET".to_string(),
        path: "/v1/status".to_string(),
        headers: vec![],
        body: None,
    };

    // 1. Send 2 consecutive 500 errors to trip the circuit breaker
    for _ in 0..2 {
        let resp = registry.call(&err_req).await.unwrap();
        assert_eq!(resp.status, 500);
    }

    // 2. 3rd normal call must be blocked immediately by open circuit breaker
    let blocked_res = registry.call(&ok_req).await;
    assert!(blocked_res.is_err());
    assert!(blocked_res.unwrap_err().to_string().contains("Circuit breaker is OPEN"));

    // 3. Trigger health check probe to healthy endpoint (/v1/status)
    let health_report = registry.check_service_health("healing_service").await.unwrap();
    assert_eq!(health_report.status, HealthState::Healthy);
    assert_eq!(health_report.http_status, Some(200));
    assert!(health_report.raw_response.is_some());
    assert!(health_report.raw_response.unwrap().contains("healthy"));

    // 4. Verify the circuit breaker was actively healed to CLOSED!
    let healed_res = registry.call(&ok_req).await;
    assert!(healed_res.is_ok(), "Service call should succeed after active probe healing");
    let resp = healed_res.unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("healthy"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wasm_host_broker_publish_to_binding() {
    let (default_broker, _) = InMemoryBroker::new(10);
    let (secondary_broker, _) = InMemoryBroker::new(10);

    let default_arc = Arc::new(default_broker);
    let secondary_arc = Arc::new(secondary_broker);

    let mut default_stream = default_arc
        .subscribe(&["orders.created".to_string()], "g_default")
        .await
        .unwrap();
    let mut secondary_stream = secondary_arc
        .subscribe(&["audit.logs".to_string()], "g_secondary")
        .await
        .unwrap();

    let mut broker_reg = BrokerRegistry::new();
    broker_reg.register("default", default_arc, true);
    broker_reg.register("analytics_kafka", secondary_arc, false);

    let cfg = FluxConfig::default_local();
    let dynamic_state = Arc::new(ArcSwap::new(Arc::new(
        DynamicChassisState::new(cfg, String::new(), "test.toml".to_string(), 1)
            .with_broker_registry(Arc::new(broker_reg)),
    )));

    let wasm_host = Arc::new(
        WasmHost::new(5, None)
            .unwrap()
            .with_dynamic_state(Some(dynamic_state.clone())),
    );

    // WAT fluxcell that tests:
    // host_broker::publish_to("analytics_kafka", "audit.logs", "{\"action\":\"login\"}")
    let wat_code = r#"
    (module
      (import "host_broker" "publish_to" (func $publish_to (param i32 i32 i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)

      (global $heap (mut i32) (i32.const 1024))

      (data (i32.const 100) "analytics_kafka")
      (data (i32.const 200) "audit.logs")
      (data (i32.const 300) "{\"action\":\"login\"}")
      (data (i32.const 500) "{\"ok\":true}")

      (func (export "allocate") (param $len i32) (result i32)
        (local $ptr i32)
        (local.set $ptr (global.get $heap))
        (global.set $heap (i32.add (local.get $ptr) (local.get $len)))
        (local.get $ptr)
      )
      (func (export "deallocate") (param i32 i32))

      (func (export "handle_event") (param i32 i32) (result i64)
        ;; Call host_broker.publish_to(broker_ptr=100, len=15, topic_ptr=200, len=10, payload_ptr=300, len=18)
        (call $publish_to
          (i32.const 100) (i32.const 15)
          (i32.const 200) (i32.const 10)
          (i32.const 300) (i32.const 18)
        )
        drop

        ;; Return packed pointer to "{\"ok\":true}" (ptr=500, len=11 -> 2147483648011)
        i64.const 2147483648011
      )
    )
    "#;

    let cell_cfg = FluxcellWasmConfig {
        timeout_ms: 5000,
        ..Default::default()
    };

    wasm_host.register_wat("test-publish-to-cell", wat_code, cell_cfg).unwrap();

    let event_payload = serde_json::json!({
        "event_id": "evt-broker-1",
        "topic": "test",
        "payload": {}
    });
    let result = wasm_host
        .invoke_event("test-publish-to-cell", &event_payload)
        .unwrap();

    assert!(result.get("ok").is_some());

    // Verify secondary broker received the published message
    let msg = secondary_stream.next().await.unwrap();
    assert_eq!(msg.topic, "audit.logs");
    assert_eq!(msg.payload, br#"{"action":"login"}"#);

    // Verify default broker stream received nothing (channel is empty)
    let default_msg = tokio::time::timeout(std::time::Duration::from_millis(50), default_stream.next()).await;
    assert!(default_msg.is_err() || default_msg.unwrap().is_none());
}
