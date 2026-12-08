use crate::wasm::abi::read_string_from_caller;
use crate::wasm::host_state::HostState;
use crate::wasm::WasmHost;
use anyhow::{anyhow, Result};
use wasmtime::{Caller, Linker};

impl WasmHost {
    pub(super) fn bind_host_broker(&self, linker: &mut Linker<HostState>) -> Result<()> {
        fn handler<'a>(
            mut caller: Caller<'a, HostState>,
            (topic_ptr, topic_len, payload_ptr, payload_len): (u32, u32, u32, u32),
        ) -> Box<dyn std::future::Future<Output = u32> + Send + 'a> {
            Box::new(async move {
                let start = std::time::Instant::now();
                let mut captured_topic = None;
                let res: Result<()> = async {
                    if !caller.data().has_capability("broker") {
                        return Err(anyhow!(
                            "Capability 'broker' not granted to fluxcell '{}'",
                            caller.data().fluxcell_name
                        ));
                    }
                    let topic = read_string_from_caller(&mut caller, topic_ptr, topic_len)?;
                    captured_topic = Some(topic.clone());
                    let payload = read_string_from_caller(&mut caller, payload_ptr, payload_len)?;

                    if let Some(reg) = caller.data().get_broker_registry() {
                        reg.publish(&topic, payload.as_bytes()).await?;
                    } else {
                        let broker = caller
                            .data()
                            .broker
                            .clone()
                            .ok_or_else(|| anyhow!("No broker configured on this chassis"))?;
                        broker.publish(&topic, payload.as_bytes()).await?;
                    }
                    Ok(())
                }
                .await;

                let duration_us = start.elapsed().as_micros() as u64;
                let status = if res.is_ok() { "ok" } else { "error" };
                caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                    call_type: "host_broker:publish".to_string(),
                    target: captured_topic.unwrap_or_else(|| "broker".to_string()),
                    duration_us,
                    status: status.to_string(),
                    detail: None,
                });

                if res.is_ok() { 1u32 } else { 0u32 }
            })
        }

        fn publish_to_handler<'a>(
            mut caller: Caller<'a, HostState>,
            (broker_ptr, broker_len, topic_ptr, topic_len, payload_ptr, payload_len): (
                u32,
                u32,
                u32,
                u32,
                u32,
                u32,
            ),
        ) -> Box<dyn std::future::Future<Output = u32> + Send + 'a> {
            Box::new(async move {
                let start = std::time::Instant::now();
                let mut captured_target = None;
                let res: Result<()> = async {
                    if !caller.data().has_capability("broker") {
                        return Err(anyhow!(
                            "Capability 'broker' not granted to fluxcell '{}'",
                            caller.data().fluxcell_name
                        ));
                    }
                    let broker_name = read_string_from_caller(&mut caller, broker_ptr, broker_len)?;
                    let topic = read_string_from_caller(&mut caller, topic_ptr, topic_len)?;
                    captured_target = Some(format!("{}:{}", broker_name, topic));
                    let payload = read_string_from_caller(&mut caller, payload_ptr, payload_len)?;

                    if let Some(reg) = caller.data().get_broker_registry() {
                        reg.publish_to(&broker_name, &topic, payload.as_bytes()).await?;
                    } else if broker_name.is_empty() || broker_name == "default" {
                        let broker = caller
                            .data()
                            .broker
                            .clone()
                            .ok_or_else(|| anyhow!("No broker configured on this chassis"))?;
                        broker.publish(&topic, payload.as_bytes()).await?;
                    } else {
                        return Err(anyhow!("Broker '{}' not found in registry", broker_name));
                    }
                    Ok(())
                }
                .await;

                let duration_us = start.elapsed().as_micros() as u64;
                let status = if res.is_ok() { "ok" } else { "error" };
                caller.data_mut().active_host_spans.push(crate::telemetry::HostCallSpan {
                    call_type: "host_broker:publish_to".to_string(),
                    target: captured_target.unwrap_or_else(|| "broker".to_string()),
                    duration_us,
                    status: status.to_string(),
                    detail: None,
                });

                if res.is_ok() { 1u32 } else { 0u32 }
            })
        }

        linker
            .func_wrap_async("host_broker", "publish", handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host-broker", "publish", handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host_broker", "publish_to", publish_to_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        linker
            .func_wrap_async("host-broker", "publish_to", publish_to_handler)
            .map_err(|e| anyhow!("{:#}", e))?;
        Ok(())
    }
}
