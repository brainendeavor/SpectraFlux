//! Outbound Broker Dispatching Bridge (`host_broker`)

#[cfg(target_arch = "wasm32")]
mod host_broker {
    #[link(wasm_import_module = "host_broker")]
    unsafe extern "C" {
        pub fn publish(topic_ptr: u32, topic_len: u32, payload_ptr: u32, payload_len: u32) -> u32;
        pub fn publish_to(
            broker_ptr: u32,
            broker_len: u32,
            topic_ptr: u32,
            topic_len: u32,
            payload_ptr: u32,
            payload_len: u32,
        ) -> u32;
    }
}

/// Publishes an event to the default host broker on the given topic.
pub fn publish_event(topic: &str, payload_json: &str) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let t_bytes = topic.as_bytes();
        let p_bytes = payload_json.as_bytes();
        let res = unsafe {
            host_broker::publish(
                t_bytes.as_ptr() as usize as u32,
                t_bytes.len() as u32,
                p_bytes.as_ptr() as usize as u32,
                p_bytes.len() as u32,
            )
        };
        res == 1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (topic, payload_json);
        true
    }
}

/// Publishes an event to a specific named secondary broker or queue on the given topic.
pub fn publish_to_broker(broker_name: &str, topic: &str, payload_json: &str) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let b_bytes = broker_name.as_bytes();
        let t_bytes = topic.as_bytes();
        let p_bytes = payload_json.as_bytes();
        let res = unsafe {
            host_broker::publish_to(
                b_bytes.as_ptr() as usize as u32,
                b_bytes.len() as u32,
                t_bytes.as_ptr() as usize as u32,
                t_bytes.len() as u32,
                p_bytes.as_ptr() as usize as u32,
                p_bytes.len() as u32,
            )
        };
        res == 1
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (broker_name, topic, payload_json);
        true
    }
}

/// High-level ergonomic handle for publishing events to default or named secondary brokers.
#[derive(Debug, Clone, Default)]
pub struct Broker {
    name: String,
}

impl Broker {
    /// Returns a handle to the default chassis message broker.
    pub fn default() -> Self {
        Self { name: String::new() }
    }

    /// Returns a handle to a specific named secondary message broker (e.g. "analytics_kafka").
    pub fn named(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }

    /// Publishes an event to the selected broker instance.
    pub fn publish(&self, topic: &str, payload_json: &str) -> bool {
        if self.name.is_empty() || self.name == "default" {
            publish_event(topic, payload_json)
        } else {
            publish_to_broker(&self.name, topic, payload_json)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_broker_named_mock() {
        let b = Broker::named("analytics_kafka");
        assert!(b.publish("analytics.events", r#"{"type":"test"}"#));
    }
}
