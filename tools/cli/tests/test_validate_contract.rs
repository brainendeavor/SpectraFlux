use clap::Parser;
use fluxcell_cli::{
    extract_subscriptions_from_rust_src, extract_subscriptions_from_ts_src, run_validate,
    topic_matches, validate_cloudevent_payload, Cli, Commands,
};
use serde_json::json;
use std::fs;
use tempfile::tempdir;

#[test]
fn test_cli_validate_argument_parsing() {
    // Test alias validate-contract
    let cli = Cli::try_parse_from([
        "fluxcell",
        "validate-contract",
        "--contract",
        "asyncapi.json",
        "--topic",
        "events.sample",
        "--strict",
        "--json",
    ])
    .expect("Failed to parse validate-contract");

    match cli.command {
        Commands::Validate {
            contract,
            topic,
            strict,
            json,
            ..
        } => {
            assert_eq!(contract.unwrap().to_str().unwrap(), "asyncapi.json");
            assert_eq!(topic, vec!["events.sample"]);
            assert!(strict);
            assert!(json);
        }
        _ => panic!("Expected Commands::Validate"),
    }
}

#[test]
fn test_topic_matching_rules() {
    // Exact matching
    assert!(topic_matches("events.sample", "events.sample"));
    assert!(!topic_matches("events.sample", "events.other"));

    // Single token wildcard (*)
    assert!(topic_matches("events.*", "events.sample"));
    assert!(topic_matches("events.*", "events.orders"));
    assert!(!topic_matches("events.*", "events.orders.created"));
    assert!(topic_matches("billing.*.created", "billing.invoice.created"));

    // Multi-token wildcard (>)
    assert!(topic_matches("events.>", "events.sample"));
    assert!(topic_matches("events.>", "events.sample.nested.item"));
    assert!(!topic_matches("billing.>", "events.sample"));

    // Universal wildcard (*)
    assert!(topic_matches("*", "anything.at.all"));
}

#[test]
fn test_subscription_extraction_rust_and_ts() {
    let rust_code = r#"
        pub struct MyCell;
        impl Fluxcell for MyCell {
            fn subscriptions() -> Vec<String> {
                vec![
                    "billing.invoice.created".to_string(),
                    "mutation.sendinvoice".to_string(),
                ]
            }
        }
    "#;
    let rust_subs = extract_subscriptions_from_rust_src(rust_code);
    assert_eq!(rust_subs, vec!["billing.invoice.created", "mutation.sendinvoice"]);

    let ts_code = r#"
        export class MyCell extends Fluxcell {
            subscriptions(): string[] {
                return ['billing.invoice.created', "mutation.sendinvoice"];
            }
        }
    "#;
    let ts_subs = extract_subscriptions_from_ts_src(ts_code);
    assert_eq!(ts_subs, vec!["billing.invoice.created", "mutation.sendinvoice"]);
}

#[test]
fn test_cloudevent_payload_validation() {
    let valid_ce = json!({
        "specversion": "1.0",
        "id": "019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e",
        "source": "/spectragql/edge-1",
        "type": "io.spectragql.command.recordvote",
        "time": "2026-10-03T22:15:30Z",
        "data": {
            "candidateId": "cand-42"
        }
    });

    let res = validate_cloudevent_payload(&valid_ce, None);
    assert!(res.valid);
    assert!(res.is_cloudevent);
    assert_eq!(res.specversion.as_deref(), Some("1.0"));
    assert_eq!(res.id.as_deref(), Some("019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e"));

    let invalid_ce = json!({
        "specversion": "0.3",
        "id": "",
        "data": {}
    });
    let res_inv = validate_cloudevent_payload(&invalid_ce, None);
    assert!(!res_inv.valid);
    assert!(res_inv.details.contains("specversion must be '1.0'"));
}

#[tokio::test]
async fn test_end_to_end_contract_validation() {
    let tmp = tempdir().expect("Failed to create tempdir");
    let contract_path = tmp.path().join("asyncapi.json");

    let asyncapi_doc = json!({
        "asyncapi": "3.0.0",
        "info": {
            "title": "SpectraGQL Test EDA Contract",
            "version": "1.0.0"
        },
        "channels": {
            "billing.invoice.created": {
                "address": "billing.invoice.created",
                "messages": {
                    "invoiceEvent": {
                        "$ref": "#/components/messages/invoiceEvent"
                    }
                }
            },
            "commands.recordvote": {
                "address": "commands.recordvote",
                "messages": {
                    "recordVoteCommand": {
                        "$ref": "#/components/messages/recordVoteCommand"
                    }
                }
            }
        },
        "operations": {
            "onInvoiceReceive": {
                "action": "receive",
                "channel": {
                    "$ref": "#/channels/billing.invoice.created"
                }
            }
        },
        "components": {
            "messages": {
                "invoiceEvent": {
                    "contentType": "application/cloudevents+json",
                    "headers": {
                        "properties": {
                            "ce-id": { "type": "string" },
                            "ce-type": { "type": "string" },
                            "ce-hlc": { "type": "string" }
                        }
                    },
                    "payload": {
                        "type": "object",
                        "properties": {
                            "invoiceId": { "type": "string" }
                        }
                    }
                },
                "recordVoteCommand": {
                    "contentType": "application/cloudevents+json",
                    "payload": { "type": "object" }
                }
            }
        }
    });

    fs::write(&contract_path, serde_json::to_string_pretty(&asyncapi_doc).unwrap()).unwrap();

    // 1. Valid matching subscriptions
    let valid_topics = vec!["billing.invoice.created".to_string()];
    let report = run_validate(
        None,
        "http://127.0.0.1:8000",
        Some(&contract_path),
        &valid_topics,
        None,
        true,
        false,
    )
    .await
    .expect("Validation should pass");

    assert!(report.passed);
    assert_eq!(report.matched_subscriptions.len(), 1);
    assert_eq!(report.matched_subscriptions[0].channel_address, "billing.invoice.created");
    assert!(report.matched_subscriptions[0].cloudevents_conformant);
    assert_eq!(report.available_unmapped_channels, vec!["commands.recordvote"]);
    assert!(report.drift_unmatched_subscriptions.is_empty());

    // 2. Wildcard subscription matching (NATS '>' multi-token wildcard)
    let wildcard_topics = vec!["billing.>".to_string()];
    let report_wc = run_validate(
        None,
        "http://127.0.0.1:8000",
        Some(&contract_path),
        &wildcard_topics,
        None,
        true,
        false,
    )
    .await
    .expect("Wildcard validation should pass");
    assert!(report_wc.passed);
    assert_eq!(report_wc.matched_subscriptions.len(), 1);

    // 3. Drift subscription in strict mode fails
    let drift_topics = vec!["unknown.legacy.topic".to_string()];
    let drift_res = run_validate(
        None,
        "http://127.0.0.1:8000",
        Some(&contract_path),
        &drift_topics,
        None,
        true,
        false,
    )
    .await;
    assert!(drift_res.is_err(), "Strict validation must fail on drift");

    // 4. Drift subscription in non-strict mode succeeds but marks passed: false
    let report_non_strict = run_validate(
        None,
        "http://127.0.0.1:8000",
        Some(&contract_path),
        &drift_topics,
        None,
        false,
        false,
    )
    .await
    .expect("Non-strict validation should not return Err");
    assert!(!report_non_strict.passed);
    assert_eq!(report_non_strict.drift_unmatched_subscriptions, vec!["unknown.legacy.topic"]);
}

#[tokio::test]
async fn test_validate_project_dir_and_payload() {
    let tmp = tempdir().expect("Failed to create tempdir");
    let project_dir = tmp.path().join("my-cell");
    fs::create_dir_all(project_dir.join("src")).unwrap();

    // Create a fluxcell src/lib.rs with subscriptions
    let lib_rs = r#"
        pub struct TestCell;
        impl Fluxcell for TestCell {
            fn subscriptions() -> Vec<String> {
                vec!["orders.processed".to_string()]
            }
        }
    "#;
    fs::write(project_dir.join("src/lib.rs"), lib_rs).unwrap();

    // Create contract
    let contract_path = tmp.path().join("asyncapi.json");
    let contract_doc = json!({
        "asyncapi": "3.0.0",
        "info": { "title": "Orders API", "version": "1.0.0" },
        "channels": {
            "orders.processed": {
                "address": "orders.processed",
                "messages": {
                    "orderEvent": {
                        "$ref": "#/components/messages/orderEvent"
                    }
                }
            }
        },
        "components": {
            "messages": {
                "orderEvent": {
                    "contentType": "application/cloudevents+json",
                    "payload": {
                        "type": "object",
                        "required": ["orderId"]
                    }
                }
            }
        }
    });
    fs::write(&contract_path, serde_json::to_string(&contract_doc).unwrap()).unwrap();

    // Create valid CloudEvent payload
    let payload_path = tmp.path().join("payload.json");
    let valid_payload = json!({
        "specversion": "1.0",
        "id": "019245fa-7b3c-71a2-9e8e-4a6f8b1c2d3e",
        "source": "/orders/service",
        "type": "io.orders.processed",
        "data": {
            "orderId": "ord-12345"
        }
    });
    fs::write(&payload_path, serde_json::to_string(&valid_payload).unwrap()).unwrap();

    // Validate project dir against contract and payload
    let report = run_validate(
        Some(&project_dir),
        "http://127.0.0.1:8000",
        Some(&contract_path),
        &[],
        Some(&payload_path),
        true,
        true, // JSON output
    )
    .await
    .expect("Project dir validation must pass");

    assert!(report.passed);
    assert_eq!(report.matched_subscriptions.len(), 1);
    assert_eq!(report.matched_subscriptions[0].subscription, "orders.processed");
    assert!(report.matched_subscriptions[0].cloudevents_conformant);
    assert!(report.payload_result.unwrap().valid);
}

