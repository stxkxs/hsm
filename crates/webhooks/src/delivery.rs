//! Webhook HTTP delivery

use crate::config::{is_private_ip, validate_url};
use crate::{signature::WebhookSigner, WebhookEvent};
use dashmap::DashMap;
use hsm_time::Timestamp;
use rand::Rng;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{redirect, Client};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// Delivery error
#[derive(Debug, Error)]
pub enum DeliveryError {
    /// HTTP error
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    /// Timeout
    #[error("Request timeout")]
    Timeout,
    /// Invalid response
    #[error("Invalid response: {status} - {message}")]
    InvalidResponse { status: u16, message: String },
    /// Max retries exceeded
    #[error("Max retries exceeded after {attempts} attempts")]
    MaxRetriesExceeded { attempts: u32 },
    /// Circuit breaker open
    #[error("Circuit breaker open for URL: {0}")]
    CircuitBreakerOpen(String),
    /// The URL is not one that webhooks may use
    #[error("Webhook URL refused: {0}")]
    UrlRefused(String),
}

/// Delivery status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    /// Successfully delivered
    Success,
    /// Failed delivery
    Failed,
    /// Pending retry
    PendingRetry,
}

/// Delivery result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryResult {
    /// Webhook ID
    pub webhook_id: String,
    /// Event ID
    pub event_id: String,
    /// Status
    pub status: DeliveryStatus,
    /// HTTP status code (if response received)
    pub http_status: Option<u16>,
    /// Attempt number
    pub attempt: u32,
    /// Timestamp
    pub timestamp: Timestamp,
    /// Duration
    pub duration_ms: u64,
    /// Error message (if failed)
    pub error: Option<String>,
}

/// Circuit breaker state for a specific URL
#[derive(Debug, Clone)]
pub struct CircuitState {
    /// Number of consecutive failures
    pub consecutive_failures: u32,
    /// Timestamp of the last failure (Unix timestamp)
    pub last_failure_time: i64,
    /// Whether the circuit is open (rejecting requests)
    pub is_open: bool,
}

impl CircuitState {
    fn new() -> Self {
        Self {
            consecutive_failures: 0,
            last_failure_time: 0,
            is_open: false,
        }
    }
}

/// Threshold for consecutive failures before opening the circuit
const CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
/// Cooldown period in seconds before allowing a retry through an open circuit
const CIRCUIT_BREAKER_COOLDOWN_SECS: i64 = 60;
/// Upper bound on the per-retry backoff delay. Caps unbounded doubling so a
/// long retry chain cannot grow the wait without limit.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Finds the addresses of a name and leaves out those that are not public. The
/// client connects to what this returns, so a name cannot pass the check and
/// then lead somewhere else.
struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            // The client puts the port of the URL in place of 0.
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let public: Vec<SocketAddr> = found.filter(|a| !is_private_ip(&a.ip())).collect();
            if public.is_empty() {
                return Err(format!("{} has no public address", name.as_str()).into());
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
}

/// HTTP webhook deliverer
///
/// It sends requests to the public internet only. It does not follow redirects,
/// and it ignores proxy settings of the environment, because a proxy would look
/// up the name itself.
pub struct WebhookDeliverer {
    client: Client,
    circuit_breaker: Arc<DashMap<String, CircuitState>>,
}

impl WebhookDeliverer {
    /// Create a new deliverer
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_secs(30))
    }

    /// Create with custom timeout
    pub fn with_timeout(timeout: Duration) -> Self {
        let client = Client::builder()
            .timeout(timeout)
            .user_agent("HSM-Webhook/1.0")
            .redirect(redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(PublicResolver))
            .build()
            .expect("Failed to create HTTP client");

        Self {
            client,
            circuit_breaker: Arc::new(DashMap::new()),
        }
    }

    /// Check if the circuit breaker is open for a given URL
    fn is_circuit_open(&self, url: &str) -> bool {
        if let Some(state) = self.circuit_breaker.get(url) {
            if state.is_open {
                let now = Timestamp::now().unix_seconds();
                // Allow retry if cooldown period has elapsed
                if now - state.last_failure_time < CIRCUIT_BREAKER_COOLDOWN_SECS {
                    return true;
                }
            }
        }
        false
    }

    /// Record a successful delivery, resetting the circuit breaker
    fn record_success(&self, url: &str) {
        self.circuit_breaker
            .insert(url.to_string(), CircuitState::new());
    }

    /// Record a failed delivery, potentially opening the circuit breaker
    fn record_failure(&self, url: &str) {
        let mut state = self
            .circuit_breaker
            .entry(url.to_string())
            .or_insert_with(CircuitState::new);
        state.consecutive_failures += 1;
        state.last_failure_time = Timestamp::now().unix_seconds();
        if state.consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD {
            state.is_open = true;
        }
    }

    /// Deliver an event to a webhook
    pub async fn deliver(
        &self,
        url: &str,
        event: &WebhookEvent,
        signer: &WebhookSigner,
        headers: &std::collections::HashMap<String, String>,
    ) -> Result<DeliveryResult, DeliveryError> {
        // The resolver only sees names, so an address is checked here.
        validate_url(url).map_err(DeliveryError::UrlRefused)?;
        self.send(url, event, signer, headers).await
    }

    async fn send(
        &self,
        url: &str,
        event: &WebhookEvent,
        signer: &WebhookSigner,
        headers: &std::collections::HashMap<String, String>,
    ) -> Result<DeliveryResult, DeliveryError> {
        let start = std::time::Instant::now();
        let payload = serde_json::to_vec(event).expect("Event serialization");
        let timestamp = Timestamp::now().unix_seconds();

        // Sign the payload
        let signature = signer.sign_with_timestamp(&payload, timestamp);

        // Build request
        let mut request = self
            .client
            .post(url)
            .header("Content-Type", "application/json")
            .header(crate::signature::headers::SIGNATURE, &signature)
            .header(crate::signature::headers::TIMESTAMP, timestamp.to_string())
            .header(crate::signature::headers::ID, &event.id)
            .header(
                crate::signature::headers::EVENT_TYPE,
                event.event_type.as_str(),
            );

        // Add custom headers
        for (name, value) in headers {
            request = request.header(name, value);
        }

        // Send request
        let response = request.body(payload).send().await?;

        let duration_ms = start.elapsed().as_millis() as u64;
        let http_status = response.status().as_u16();

        if response.status().is_success() {
            Ok(DeliveryResult {
                webhook_id: String::new(), // Set by caller
                event_id: event.id.clone(),
                status: DeliveryStatus::Success,
                http_status: Some(http_status),
                attempt: 1,
                timestamp: Timestamp::now(),
                duration_ms,
                error: None,
            })
        } else {
            let body = response.text().await.unwrap_or_default();
            Err(DeliveryError::InvalidResponse {
                status: http_status,
                message: body,
            })
        }
    }

    /// Deliver with retries
    pub async fn deliver_with_retries(
        &self,
        url: &str,
        event: &WebhookEvent,
        signer: &WebhookSigner,
        headers: &std::collections::HashMap<String, String>,
        max_retries: u32,
        initial_delay: Duration,
    ) -> DeliveryResult {
        // Check circuit breaker before attempting delivery
        if self.is_circuit_open(url) {
            return DeliveryResult {
                webhook_id: String::new(),
                event_id: event.id.clone(),
                status: DeliveryStatus::Failed,
                http_status: None,
                attempt: 0,
                timestamp: Timestamp::now(),
                duration_ms: 0,
                error: Some(format!("Circuit breaker open for URL: {}", url)),
            };
        }

        let mut attempt = 0;
        let mut delay = initial_delay;

        loop {
            attempt += 1;

            match self.deliver(url, event, signer, headers).await {
                Ok(mut result) => {
                    result.attempt = attempt;
                    self.record_success(url);
                    return result;
                }
                Err(e) => {
                    self.record_failure(url);

                    if attempt >= max_retries || matches!(e, DeliveryError::UrlRefused(_)) {
                        return DeliveryResult {
                            webhook_id: String::new(),
                            event_id: event.id.clone(),
                            status: DeliveryStatus::Failed,
                            http_status: None,
                            attempt,
                            timestamp: Timestamp::now(),
                            duration_ms: 0,
                            error: Some(e.to_string()),
                        };
                    }

                    // Check circuit breaker after recording failure
                    if self.is_circuit_open(url) {
                        return DeliveryResult {
                            webhook_id: String::new(),
                            event_id: event.id.clone(),
                            status: DeliveryStatus::Failed,
                            http_status: None,
                            attempt,
                            timestamp: Timestamp::now(),
                            duration_ms: 0,
                            error: Some(format!("Circuit breaker open for URL: {}", url)),
                        };
                    }

                    // Exponential backoff with equal jitter. The jitter
                    // decorrelates retries across many webhooks failing at the
                    // same time, preventing a synchronized retry storm
                    // (thundering herd) from hammering a recovering endpoint.
                    let half = delay / 2;
                    let jitter_ms = if half.is_zero() {
                        0
                    } else {
                        rand::thread_rng().gen_range(0..=half.as_millis() as u64)
                    };
                    let sleep_for = half + Duration::from_millis(jitter_ms);
                    tokio::time::sleep(sleep_for).await;
                    delay = (delay * 2).min(MAX_BACKOFF);
                }
            }
        }
    }
}

impl Default for WebhookDeliverer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn test_delivery_result_creation() {
        let result = DeliveryResult {
            webhook_id: "wh-123".to_string(),
            event_id: "evt-456".to_string(),
            status: DeliveryStatus::Success,
            http_status: Some(200),
            attempt: 1,
            timestamp: Timestamp::now(),
            duration_ms: 150,
            error: None,
        };

        assert_eq!(result.status, DeliveryStatus::Success);
        assert_eq!(result.http_status, Some(200));
    }

    #[tokio::test]
    async fn test_deliverer_creation() {
        let deliverer = WebhookDeliverer::new();
        // A freshly created deliverer should have no open circuits.
        assert!(!deliverer.is_circuit_open("https://example.com/webhook"));

        let deliverer_with_timeout = WebhookDeliverer::with_timeout(Duration::from_secs(60));
        assert!(!deliverer_with_timeout.is_circuit_open("https://example.com/webhook"));
    }

    /// A name can lead to an internal address, and a public server can send the
    /// client on to one.
    #[tokio::test]
    async fn test_requests_stay_on_the_public_internet() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let redirect = ResponseTemplate::new(307).insert_header("Location", "/internal");
        Mock::given(any())
            .respond_with(redirect)
            .mount(&server)
            .await;
        let port = server.address().port();
        let deliverer = WebhookDeliverer::new();
        let event = WebhookEvent::new(crate::WebhookEventType::Test, "default", json!({}));
        let signer = WebhookSigner::new("secret_key_12345678");
        let headers = Default::default();

        let url = format!("http://localhost:{port}/hook");
        let result = deliverer.send(&url, &event, &signer, &headers).await;
        assert!(matches!(result, Err(DeliveryError::Http(e)) if e.is_connect()));
        assert_eq!(server.received_requests().await.unwrap().len(), 0);

        let url = format!("http://127.0.0.1:{port}/hook");
        let result = deliverer.send(&url, &event, &signer, &headers).await;
        assert!(matches!(
            result,
            Err(DeliveryError::InvalidResponse { status: 307, .. })
        ));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);

        let url = format!("https://127.0.0.1:{port}/hook");
        let delay = Duration::from_secs(60);
        let result = deliverer
            .deliver_with_retries(&url, &event, &signer, &headers, 5, delay)
            .await;
        assert_eq!((result.status, result.attempt), (DeliveryStatus::Failed, 1));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// Addresses are looked up without a name server.
    #[tokio::test]
    async fn test_resolver_keeps_public_addresses() {
        let resolve = |name: &str| PublicResolver.resolve(name.parse().unwrap());

        let found: Vec<_> = resolve("93.184.215.14").await.unwrap().collect();
        assert_eq!(found, ["93.184.215.14:0".parse().unwrap()]);
        assert!(resolve("10.0.0.1").await.is_err());
    }

    #[test]
    fn test_circuit_breaker_initially_closed() {
        let deliverer = WebhookDeliverer::new();
        assert!(!deliverer.is_circuit_open("https://example.com/webhook"));
    }

    #[test]
    fn test_circuit_breaker_opens_after_threshold() {
        let deliverer = WebhookDeliverer::new();
        let url = "https://example.com/webhook";

        // Record failures up to threshold
        for _ in 0..CIRCUIT_BREAKER_THRESHOLD {
            deliverer.record_failure(url);
        }

        assert!(deliverer.is_circuit_open(url));
    }

    #[test]
    fn test_circuit_breaker_resets_on_success() {
        let deliverer = WebhookDeliverer::new();
        let url = "https://example.com/webhook";

        // Open the circuit
        for _ in 0..CIRCUIT_BREAKER_THRESHOLD {
            deliverer.record_failure(url);
        }
        assert!(deliverer.is_circuit_open(url));

        // Reset on success
        deliverer.record_success(url);
        assert!(!deliverer.is_circuit_open(url));
    }
}
