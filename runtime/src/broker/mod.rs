use anyhow::{anyhow, Result};
use futures_util::Stream;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

pub mod processor;
pub use processor::EventProcessor;

#[derive(Debug, Clone)]
pub struct BrokerMessage {
    pub id: String,
    pub topic: String,
    pub payload: Vec<u8>,
    pub delivery_attempt: u32,
    pub headers: HashMap<String, String>,
}

impl BrokerMessage {
    pub fn new(id: String, topic: String, payload: Vec<u8>) -> Self {
        Self {
            id,
            topic,
            payload,
            delivery_attempt: 1,
            headers: HashMap::new(),
        }
    }

    pub fn with_headers(mut self, headers: HashMap<String, String>) -> Self {
        self.headers = headers;
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|s| s.as_str()).or_else(|| {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        })
    }

    pub fn cloudevent_id(&self) -> Option<&str> {
        self.header("ce-id").or_else(|| self.header("ce_id"))
    }

    pub fn cloudevent_type(&self) -> Option<&str> {
        self.header("ce-type").or_else(|| self.header("ce_type"))
    }

    pub fn cloudevent_hlc(&self) -> Option<&str> {
        self.header("ce-hlc").or_else(|| self.header("ce_hlc"))
    }

    pub fn cloudevent_operation(&self) -> Option<&str> {
        self.header("ce-operation").or_else(|| self.header("ce_operation"))
    }
}

#[async_trait::async_trait]
pub trait BrokerConsumerAdapter: Send + Sync {
    async fn subscribe(
        &self,
        subjects: &[String],
        group: &str,
    ) -> Result<Pin<Box<dyn Stream<Item = BrokerMessage> + Send>>>;
    async fn ack(&self, message: &BrokerMessage) -> Result<()>;
    async fn nack(&self, message: &BrokerMessage, delay: Duration) -> Result<()>;
    async fn publish(&self, topic: &str, payload: &[u8]) -> Result<()>;
}

pub struct ChannelStream {
    rx: mpsc::Receiver<BrokerMessage>,
}

impl Stream for ChannelStream {
    type Item = BrokerMessage;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

/// In-memory broker adapter for unit testing and local development
pub struct InMemoryBroker {
    sender: mpsc::Sender<BrokerMessage>,
    receiver: tokio::sync::Mutex<Option<mpsc::Receiver<BrokerMessage>>>,
}

impl InMemoryBroker {
    pub fn new(capacity: usize) -> (Self, mpsc::Sender<BrokerMessage>) {
        let (tx, rx) = mpsc::channel(capacity);
        let broker = Self {
            sender: tx.clone(),
            receiver: tokio::sync::Mutex::new(Some(rx)),
        };
        (broker, tx)
    }
}

#[async_trait::async_trait]
impl BrokerConsumerAdapter for InMemoryBroker {
    async fn subscribe(
        &self,
        _subjects: &[String],
        _group: &str,
    ) -> Result<Pin<Box<dyn Stream<Item = BrokerMessage> + Send>>> {
        let mut rx_guard = self.receiver.lock().await;
        let rx = rx_guard
            .take()
            .ok_or_else(|| anyhow!("InMemoryBroker receiver already subscribed"))?;
        let stream = ChannelStream { rx };
        Ok(Box::pin(stream))
    }

    async fn ack(&self, _message: &BrokerMessage) -> Result<()> {
        Ok(())
    }

    async fn nack(&self, message: &BrokerMessage, delay: Duration) -> Result<()> {
        let tx = self.sender.clone();
        let mut msg = message.clone();
        msg.delivery_attempt += 1;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = tx.send(msg).await;
        });
        Ok(())
    }

    async fn publish(&self, topic: &str, payload: &[u8]) -> Result<()> {
        let msg = BrokerMessage::new(
            uuid::Uuid::now_v7().to_string(),
            topic.to_string(),
            payload.to_vec(),
        );
        let _ = self.sender.send(msg).await;
        Ok(())
    }
}

#[cfg(feature = "nats")]
pub struct NatsConsumerAdapter {
    client: async_nats::Client,
    jetstream: async_nats::jetstream::Context,
    pending_acks: Arc<tokio::sync::Mutex<HashMap<String, async_nats::jetstream::Message>>>,
}

#[cfg(feature = "nats")]
impl NatsConsumerAdapter {
    pub async fn connect(addr: &str) -> Result<Self> {
        let client = async_nats::connect(addr)
            .await
            .map_err(|e| anyhow!("Failed to connect to NATS at {}: {}", addr, e))?;
        let jetstream = async_nats::jetstream::new(client.clone());
        Ok(Self {
            client,
            jetstream,
            pending_acks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        })
    }
}

#[cfg(feature = "nats")]
#[async_trait::async_trait]
impl BrokerConsumerAdapter for NatsConsumerAdapter {
    async fn subscribe(
        &self,
        subjects: &[String],
        group: &str,
    ) -> Result<Pin<Box<dyn Stream<Item = BrokerMessage> + Send>>> {
        if subjects.is_empty() {
            return Err(anyhow!("No subjects provided for NATS subscription"));
        }

        use futures_util::StreamExt;

        // Primary path: Durable NATS JetStream Pull Consumer with explicit Ack/Nak.
        // Defaults to "mutations" to align with SpectraGQL's JetStream stream.
        let stream_name = std::env::var("FLUX_BROKER_STREAM")
            .or_else(|_| std::env::var("FLUX__BROKER__STREAM"))
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "mutations".to_string());
        let durable_name: String = group
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
            .collect();

        let js_stream_res = match self.jetstream.get_stream(&stream_name).await {
            Ok(existing) => Ok(existing),
            Err(_) => {
                self.jetstream
                    .get_or_create_stream(async_nats::jetstream::stream::Config {
                        name: stream_name.clone(),
                        subjects: subjects.to_vec(),
                        ..Default::default()
                    })
                    .await
            }
        };

        if let Ok(js_stream) = js_stream_res {
            let consumer_cfg = async_nats::jetstream::consumer::pull::Config {
                durable_name: Some(durable_name.clone()),
                ack_policy: async_nats::jetstream::consumer::AckPolicy::Explicit,
                filter_subjects: subjects.to_vec(),
                ..Default::default()
            };
            match js_stream.get_or_create_consumer(&durable_name, consumer_cfg).await {
                Ok(consumer) => match consumer.messages().await {
                    Ok(messages) => {
                        log::info!(
                            "Subscribed via NATS JetStream durable consumer '{}' on stream '{}' (subjects: {:?})",
                            durable_name,
                            stream_name,
                            subjects
                        );
                        let pending = Arc::clone(&self.pending_acks);
                        let mapped = messages.filter_map(move |res| {
                            let pending = Arc::clone(&pending);
                            async move {
                                let js_msg = match res {
                                    Ok(m) => m,
                                    Err(e) => {
                                        log::warn!("JetStream consumer message error: {}", e);
                                        return None;
                                    }
                                };
                                let mut headers = HashMap::new();
                                if let Some(nats_headers) = &js_msg.message.headers {
                                    for (k, v) in nats_headers.iter() {
                                        if let Some(first) = v.iter().next() {
                                            headers.insert(k.to_string(), first.to_string());
                                        }
                                    }
                                }
                                let id = headers
                                    .get("ce-id")
                                    .or_else(|| headers.get("ce_id"))
                                    .cloned()
                                    .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
                                let delivery_attempt = js_msg
                                    .info()
                                    .map(|i| i.delivered as u32)
                                    .unwrap_or(1);
                                let subject = js_msg.message.subject.to_string();
                                let payload = js_msg.message.payload.to_vec();

                                // Retain JetStream handle for explicit ack()/nack()
                                {
                                    let mut guard = pending.lock().await;
                                    guard.insert(id.clone(), js_msg);
                                }

                                let mut broker_msg = BrokerMessage::new(id, subject, payload)
                                    .with_headers(headers);
                                broker_msg.delivery_attempt = delivery_attempt;
                                Some(broker_msg)
                            }
                        });
                        return Ok(Box::pin(mapped));
                    }
                    Err(e) => {
                        log::warn!(
                            "JetStream consumer '{}' message stream failed ({}); falling back to Core NATS queue_subscribe",
                            durable_name,
                            e
                        );
                    }
                },
                Err(e) => {
                    log::warn!(
                        "JetStream consumer '{}' creation failed ({}); falling back to Core NATS queue_subscribe",
                        durable_name,
                        e
                    );
                }
            }
        } else if let Err(e) = js_stream_res {
            log::warn!(
                "NATS JetStream stream '{}' unavailable ({}); falling back to Core NATS queue_subscribe (at-most-once)",
                stream_name,
                e
            );
        }

        // Fallback path: Core NATS queue_subscribe (for dev servers without -js)
        let mut streams = Vec::new();
        for subject in subjects {
            let sub = self
                .client
                .queue_subscribe(subject.clone(), group.to_string())
                .await
                .map_err(|e| anyhow!("NATS queue_subscribe error for '{}': {}", subject, e))?;

            let mapped = sub.map(|msg| {
                let mut headers = HashMap::new();
                if let Some(nats_headers) = &msg.headers {
                    for (k, v) in nats_headers.iter() {
                        if let Some(first) = v.iter().next() {
                            headers.insert(k.to_string(), first.to_string());
                        }
                    }
                }
                let id = headers
                    .get("ce-id")
                    .or_else(|| headers.get("ce_id"))
                    .cloned()
                    .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());

                BrokerMessage::new(
                    id,
                    msg.subject.to_string(),
                    msg.payload.to_vec(),
                ).with_headers(headers)
            });
            streams.push(mapped);
        }

        let select_stream = futures_util::stream::select_all(streams);
        Ok(Box::pin(select_stream))
    }

    async fn ack(&self, message: &BrokerMessage) -> Result<()> {
        let js_msg = {
            let mut guard = self.pending_acks.lock().await;
            guard.remove(&message.id)
        };
        if let Some(msg) = js_msg {
            msg.ack()
                .await
                .map_err(|e| anyhow!("JetStream ack failed for '{}': {}", message.id, e))?;
        }
        Ok(())
    }

    async fn nack(&self, message: &BrokerMessage, delay: Duration) -> Result<()> {
        let js_msg = {
            let mut guard = self.pending_acks.lock().await;
            guard.remove(&message.id)
        };
        if let Some(msg) = js_msg {
            msg.ack_with(async_nats::jetstream::AckKind::Nak(Some(delay)))
                .await
                .map_err(|e| anyhow!("JetStream nack failed for '{}': {}", message.id, e))?;
        }
        Ok(())
    }

    async fn publish(&self, topic: &str, payload: &[u8]) -> Result<()> {
        if let Ok(ack_fut) = self
            .jetstream
            .publish(topic.to_string(), payload.to_vec().into())
            .await
        {
            if ack_fut.await.is_ok() {
                return Ok(());
            }
        }
        self.client
            .publish(topic.to_string(), payload.to_vec().into())
            .await
            .map_err(|e| anyhow!("NATS publish error: {}", e))
    }
}

pub async fn create_broker(
    config: &crate::config::BrokerConfig,
) -> Result<Arc<dyn BrokerConsumerAdapter>> {
    match config.method.to_lowercase().as_str() {
        #[cfg(feature = "nats")]
        "nats" => {
            let adapter = NatsConsumerAdapter::connect(&config.addr).await?;
            Ok(Arc::new(adapter))
        }
        "in_memory" | "memory" => {
            let (adapter, _) = InMemoryBroker::new(1024);
            Ok(Arc::new(adapter))
        }
        other => Err(anyhow!("Unsupported broker method: '{}'", other)),
    }
}

/// Registry of configured message brokers for multi-queue and multi-broker outbound dispatch
pub struct BrokerRegistry {
    brokers: HashMap<String, Arc<dyn BrokerConsumerAdapter>>,
    default_broker: Option<Arc<dyn BrokerConsumerAdapter>>,
}

impl BrokerRegistry {
    pub fn new() -> Self {
        Self {
            brokers: HashMap::new(),
            default_broker: None,
        }
    }

    pub fn register(&mut self, name: &str, broker: Arc<dyn BrokerConsumerAdapter>, is_default: bool) {
        self.brokers.insert(name.to_string(), broker.clone());
        if is_default || self.default_broker.is_none() || name == "default" {
            self.default_broker = Some(broker);
        }
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn BrokerConsumerAdapter>> {
        if name.is_empty() || name == "default" {
            self.default_broker.clone()
        } else {
            self.brokers.get(name).cloned()
        }
    }

    pub fn list(&self) -> Vec<String> {
        let mut names: Vec<String> = self.brokers.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn is_empty(&self) -> bool {
        self.brokers.is_empty() && self.default_broker.is_none()
    }

    pub async fn publish(&self, topic: &str, payload: &[u8]) -> Result<()> {
        let broker = self
            .default_broker
            .as_ref()
            .ok_or_else(|| anyhow!("No default broker configured on this chassis"))?;
        broker.publish(topic, payload).await
    }

    pub async fn publish_to(&self, broker_name: &str, topic: &str, payload: &[u8]) -> Result<()> {
        if broker_name.is_empty() || broker_name == "default" {
            return self.publish(topic, payload).await;
        }
        let broker = self
            .get(broker_name)
            .ok_or_else(|| anyhow!("Broker '{}' not found in chassis registry", broker_name))?;
        broker.publish(topic, payload).await
    }
}

impl Default for BrokerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for BrokerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerRegistry")
            .field("brokers", &self.list())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    #[tokio::test]
    async fn test_in_memory_broker_pub_sub() {
        let (broker, tx) = InMemoryBroker::new(10);
        let mut stream = broker
            .subscribe(&["test.events".to_string()], "group-1")
            .await
            .unwrap();

        tx.send(BrokerMessage::new(
            "msg-1".to_string(),
            "test.events".to_string(),
            b"hello flux".to_vec(),
        ))
        .await
        .unwrap();

        let msg = stream.next().await.unwrap();
        assert_eq!(msg.id, "msg-1");
        assert_eq!(msg.topic, "test.events");
        assert_eq!(msg.payload, b"hello flux");
        assert_eq!(msg.delivery_attempt, 1);
    }
}
