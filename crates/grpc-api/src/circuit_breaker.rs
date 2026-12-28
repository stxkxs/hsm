//! Circuit breaker pattern implementation for fault tolerance.
//!
//! This module provides a circuit breaker to protect services from cascading failures
//! by detecting failures and temporarily blocking requests to failing services.
//!
//! # Circuit Breaker Pattern
//!
//! The circuit breaker acts like an electrical circuit breaker:
//! - Monitors operation failures
//! - "Opens" the circuit after threshold failures
//! - Periodically tests recovery by "half-opening"
//! - "Closes" the circuit when service recovers
//!
//! # State Machine
//!
//! ```text
//! ┌─────────┐
//! │ Closed  │  ◄─── Normal operation, all requests allowed
//! └────┬────┘
//!      │ failures >= threshold
//!      ▼
//! ┌─────────┐
//! │  Open   │  ◄─── Reject all requests immediately
//! └────┬────┘
//!      │ timeout elapsed
//!      ▼
//! ┌──────────┐
//! │HalfOpen  │  ◄─── Allow limited requests to test recovery
//! └────┬─────┘
//!      │
//!      ├─ successes >= threshold ──► Closed
//!      └─ any failure ─────────────► Open
//! ```
//!
//! # Use Cases
//!
//! - **Downstream Service Protection**: Prevent overwhelming a failing service
//! - **Fast Failure**: Fail quickly instead of waiting for timeout
//! - **Automatic Recovery**: Test service health and recover automatically
//! - **Resource Conservation**: Avoid wasting resources on doomed requests
//!
//! # Examples
//!
//! Basic usage:
//!
//! ```
//! use hsm_grpc_api::{CircuitBreaker, CircuitBreakerConfig};
//! use std::time::Duration;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Create circuit breaker with custom config
//! let config = CircuitBreakerConfig {
//!     failure_threshold: 5,       // Open after 5 failures
//!     success_threshold: 2,       // Close after 2 successes in half-open
//!     timeout: Duration::from_secs(60),  // Try recovery after 60s
//!     half_open_max_requests: 1,  // Test with 1 request at a time
//! };
//!
//! let breaker = CircuitBreaker::new(config);
//!
//! // Execute operations through circuit breaker
//! match breaker.call(|| {
//!     // Your potentially failing operation
//!     Ok::<_, ()>(())
//! }) {
//!     Ok(result) => println!("Operation succeeded: {:?}", result),
//!     Err(err) => println!("Circuit breaker rejected or operation failed: {:?}", err),
//! }
//!
//! // Check circuit state
//! println!("Circuit state: {:?}", breaker.state());
//! # Ok(())
//! # }
//! ```

use parking_lot::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Errors returned by circuit breaker operations.
#[derive(Debug, Error)]
pub enum CircuitBreakerError {
    /// Circuit is open and rejecting all requests.
    ///
    /// This occurs when:
    /// - Failures exceeded the threshold
    /// - Timeout period hasn't elapsed yet
    #[error("Circuit breaker is open")]
    CircuitOpen,

    /// Too many concurrent requests in half-open state.
    ///
    /// This occurs when:
    /// - Circuit is in half-open state
    /// - Number of concurrent test requests exceeds `half_open_max_requests`
    #[error("Too many requests in half-open state")]
    TooManyRequests,
}

/// Circuit breaker state.
///
/// The circuit transitions between these states based on operation results:
///
/// - **Closed**: Normal operation, all requests pass through
/// - **Open**: Failing, rejects all requests immediately
/// - **HalfOpen**: Testing recovery, allows limited requests
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Normal operation - requests pass through, failures are counted.
    Closed,
    /// Service is failing - all requests are rejected immediately.
    Open,
    /// Testing recovery - limited requests allowed to test if service recovered.
    HalfOpen,
}

/// Circuit breaker implementation to prevent cascading failures.
///
/// This struct implements the circuit breaker pattern with:
/// - Atomic counters for thread-safe failure/success tracking
/// - RwLock for state transitions (rare writes, frequent reads)
/// - Automatic state transitions based on configured thresholds
/// - Configurable timeout and concurrency limits
///
/// # Thread Safety
///
/// The circuit breaker is thread-safe and can be shared across threads via
/// `Arc<CircuitBreaker>` or by cloning (which clones the Arc internally).
///
/// # Performance
///
/// - Fast path (closed state): Single atomic check
/// - State transitions: Lock acquisition required (infrequent)
/// - Memory overhead: ~200 bytes per instance
pub struct CircuitBreaker {
    state: Arc<RwLock<CircuitState>>,
    failure_count: Arc<AtomicU64>,
    success_count: Arc<AtomicU64>,
    last_failure_time: Arc<RwLock<Option<Instant>>>,
    config: CircuitBreakerConfig,
    /// Requests that are running now and were let through in half-open state
    half_open_requests: Arc<AtomicU64>,
}

/// Counts one request in [`CircuitBreaker::half_open_requests`] until it is dropped, which also
/// happens if the request panics.
struct HalfOpenRequest(Arc<AtomicU64>);

impl HalfOpenRequest {
    fn start(running: &Arc<AtomicU64>) -> Self {
        running.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(running))
    }
}

impl Drop for HalfOpenRequest {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Configuration for circuit breaker behavior.
///
/// # Fields
///
/// - `failure_threshold`: Number of consecutive failures before opening the circuit
/// - `success_threshold`: Number of successful requests needed to close from half-open
/// - `timeout`: Duration to wait before transitioning from open to half-open
/// - `half_open_max_requests`: Maximum concurrent requests allowed in half-open state
///
/// # Tuning Guidelines
///
/// ## failure_threshold
///
/// - **Low (1-3)**: Very sensitive, opens quickly (good for critical paths)
/// - **Medium (5-10)**: Balanced, tolerates transient errors (recommended)
/// - **High (20+)**: Tolerant, only opens for sustained failures
///
/// ## success_threshold
///
/// - **Low (1-2)**: Quick recovery (recommended for fast-recovering services)
/// - **Medium (3-5)**: More conservative (good for unstable services)
/// - **High (10+)**: Very cautious (rarely needed)
///
/// ## timeout
///
/// - **Short (1-10s)**: Test recovery frequently (good for transient issues)
/// - **Medium (30-60s)**: Standard timeout (recommended)
/// - **Long (5+ min)**: Give service time to fully recover (good for cold starts)
///
/// ## half_open_max_requests
///
/// - **1**: Safest, test with one request (recommended)
/// - **2-5**: Faster recovery testing
/// - **10+**: Risk overwhelming recovering service (not recommended)
///
/// # Examples
///
/// Sensitive configuration (open fast, recover fast):
///
/// ```
/// use hsm_grpc_api::CircuitBreakerConfig;
/// use std::time::Duration;
///
/// let config = CircuitBreakerConfig {
///     failure_threshold: 3,
///     success_threshold: 1,
///     timeout: Duration::from_secs(10),
///     half_open_max_requests: 1,
/// };
/// ```
///
/// Conservative configuration (tolerant, careful recovery):
///
/// ```
/// use hsm_grpc_api::CircuitBreakerConfig;
/// use std::time::Duration;
///
/// let config = CircuitBreakerConfig {
///     failure_threshold: 10,
///     success_threshold: 5,
///     timeout: Duration::from_secs(120),
///     half_open_max_requests: 1,
/// };
/// ```
#[derive(Debug, Clone)]
pub struct CircuitBreakerConfig {
    /// Number of failures before opening circuit.
    pub failure_threshold: u64,
    /// Number of successes to close circuit from half-open.
    pub success_threshold: u64,
    /// Time to wait before trying half-open state.
    pub timeout: Duration,
    /// Maximum concurrent requests in half-open state.
    pub half_open_max_requests: usize,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            success_threshold: 2,
            timeout: Duration::from_secs(60),
            half_open_max_requests: 1,
        }
    }
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            state: Arc::new(RwLock::new(CircuitState::Closed)),
            failure_count: Arc::new(AtomicU64::new(0)),
            success_count: Arc::new(AtomicU64::new(0)),
            last_failure_time: Arc::new(RwLock::new(None)),
            config,
            half_open_requests: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Execute an operation through the circuit breaker.
    ///
    /// Returns `Err(CircuitBreakerError)` only when the breaker itself rejects the call
    /// (circuit open, too many half-open requests). When the breaker allows the call,
    /// the inner `Result<T, E>` is returned so the caller sees the actual operation
    /// outcome (and its error type). Inner errors still count toward the failure
    /// threshold that opens the breaker.
    pub fn call<F, T, E>(&self, f: F) -> Result<Result<T, E>, CircuitBreakerError>
    where
        F: FnOnce() -> Result<T, E>,
    {
        self.call_counting(f, |_| true)
    }

    /// Like [`call`](Self::call), but only inner errors for which `is_fault` returns true count as
    /// failures.
    ///
    /// Any other error is the fault of the request and says nothing about the service, so it changes
    /// nothing: it neither opens the circuit, nor resets the failure count, nor helps to close it.
    pub fn call_counting<F, T, E>(
        &self,
        f: F,
        is_fault: impl FnOnce(&E) -> bool,
    ) -> Result<Result<T, E>, CircuitBreakerError>
    where
        F: FnOnce() -> Result<T, E>,
    {
        // Check current state and potentially transition
        let _half_open_request = self.check_state()?;

        // Execute the call
        let result = f();
        match &result {
            Ok(_) => self.on_success(),
            Err(error) if is_fault(error) => self.on_failure(),
            Err(_) => {}
        }
        Ok(result)
    }

    /// Check and update circuit breaker state
    fn check_state(&self) -> Result<Option<HalfOpenRequest>, CircuitBreakerError> {
        let mut state = self.state.write();

        match *state {
            CircuitState::Closed => Ok(None),

            CircuitState::Open => {
                // Check if timeout has elapsed
                let last_failure = self.last_failure_time.read();
                if let Some(last_time) = *last_failure {
                    if last_time.elapsed() >= self.config.timeout {
                        // Transition to half-open
                        *state = CircuitState::HalfOpen;
                        self.success_count.store(0, Ordering::Relaxed);
                        self.failure_count.store(0, Ordering::Relaxed);
                        Ok(Some(HalfOpenRequest::start(&self.half_open_requests)))
                    } else {
                        Err(CircuitBreakerError::CircuitOpen)
                    }
                } else {
                    Err(CircuitBreakerError::CircuitOpen)
                }
            }

            CircuitState::HalfOpen => {
                // Limit concurrent requests in half-open state
                let current_requests = self.half_open_requests.load(Ordering::Relaxed);
                if current_requests >= self.config.half_open_max_requests as u64 {
                    Err(CircuitBreakerError::TooManyRequests)
                } else {
                    Ok(Some(HalfOpenRequest::start(&self.half_open_requests)))
                }
            }
        }
    }

    /// Record successful operation
    fn on_success(&self) {
        let state = self.state.read();

        match *state {
            CircuitState::Closed => {
                // Reset failure count on success
                self.failure_count.store(0, Ordering::Relaxed);
            }

            CircuitState::HalfOpen => {
                let successes = self.success_count.fetch_add(1, Ordering::Relaxed) + 1;

                // Check if we should close the circuit
                if successes >= self.config.success_threshold {
                    drop(state);
                    let mut state = self.state.write();
                    *state = CircuitState::Closed;
                    self.failure_count.store(0, Ordering::Relaxed);
                    self.success_count.store(0, Ordering::Relaxed);
                }
            }

            CircuitState::Open => {
                // Shouldn't happen, but handle gracefully
            }
        }
    }

    /// Record failed operation
    fn on_failure(&self) {
        let state = self.state.read();

        match *state {
            CircuitState::Closed => {
                let failures = self.failure_count.fetch_add(1, Ordering::Relaxed) + 1;

                // Check if we should open the circuit
                if failures >= self.config.failure_threshold {
                    drop(state);
                    let mut state = self.state.write();
                    *state = CircuitState::Open;
                    *self.last_failure_time.write() = Some(Instant::now());
                }
            }

            CircuitState::HalfOpen => {
                // Any failure in half-open immediately opens the circuit
                drop(state);
                let mut state = self.state.write();
                *state = CircuitState::Open;
                *self.last_failure_time.write() = Some(Instant::now());
                self.failure_count.store(0, Ordering::Relaxed);
                self.success_count.store(0, Ordering::Relaxed);
            }

            CircuitState::Open => {
                // Already open, update last failure time
                *self.last_failure_time.write() = Some(Instant::now());
            }
        }
    }

    /// Get current state
    pub fn state(&self) -> CircuitState {
        *self.state.read()
    }

    /// Get statistics
    pub fn stats(&self) -> CircuitBreakerStats {
        CircuitBreakerStats {
            state: self.state(),
            failure_count: self.failure_count.load(Ordering::Relaxed),
            success_count: self.success_count.load(Ordering::Relaxed),
        }
    }

    /// Reset circuit breaker to closed state
    pub fn reset(&self) {
        let mut state = self.state.write();
        *state = CircuitState::Closed;
        self.failure_count.store(0, Ordering::Relaxed);
        self.success_count.store(0, Ordering::Relaxed);
        *self.last_failure_time.write() = None;
    }
}

impl Clone for CircuitBreaker {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            failure_count: Arc::clone(&self.failure_count),
            success_count: Arc::clone(&self.success_count),
            last_failure_time: Arc::clone(&self.last_failure_time),
            config: self.config.clone(),
            half_open_requests: Arc::clone(&self.half_open_requests),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CircuitBreakerStats {
    pub state: CircuitState,
    pub failure_count: u64,
    pub success_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_circuit_breaker_closed_state() {
        let config = CircuitBreakerConfig {
            failure_threshold: 3,
            success_threshold: 2,
            timeout: Duration::from_secs(1),
            half_open_max_requests: 1,
        };
        let cb = CircuitBreaker::new(config);

        assert_eq!(cb.state(), CircuitState::Closed);
    }

    #[test]
    fn test_circuit_breaker_opens_after_failures() {
        let config = CircuitBreakerConfig {
            failure_threshold: 3,
            success_threshold: 2,
            timeout: Duration::from_secs(1),
            half_open_max_requests: 1,
        };
        let cb = CircuitBreaker::new(config);

        // Simulate failures
        for _ in 0..3 {
            let _ = cb.call(|| -> Result<(), ()> { Err(()) });
        }

        assert_eq!(cb.state(), CircuitState::Open);
    }

    #[test]
    fn test_circuit_breaker_rejects_when_open() {
        let config = CircuitBreakerConfig {
            failure_threshold: 2,
            success_threshold: 2,
            timeout: Duration::from_secs(60),
            half_open_max_requests: 1,
        };
        let cb = CircuitBreaker::new(config);

        // Open the circuit
        for _ in 0..2 {
            let _ = cb.call(|| -> Result<(), ()> { Err(()) });
        }

        assert_eq!(cb.state(), CircuitState::Open);

        // Should reject requests
        let result = cb.call(|| -> Result<(), ()> { Ok(()) });
        assert!(result.is_err());
    }

    #[test]
    fn test_circuit_breaker_half_open_after_timeout() {
        let config = CircuitBreakerConfig {
            failure_threshold: 2,
            success_threshold: 2,
            timeout: Duration::from_millis(100),
            half_open_max_requests: 1,
        };
        let cb = CircuitBreaker::new(config);

        // Open the circuit
        for _ in 0..2 {
            let _ = cb.call(|| -> Result<(), ()> { Err(()) });
        }

        assert_eq!(cb.state(), CircuitState::Open);

        // Wait for timeout
        std::thread::sleep(Duration::from_millis(150));

        // Next call should transition to half-open
        let _ = cb.call(|| -> Result<(), ()> { Ok(()) });
        let stats = cb.stats();
        assert!(stats.state == CircuitState::HalfOpen || stats.state == CircuitState::Closed);
    }

    #[test]
    fn test_circuit_breaker_closes_after_successes() {
        let config = CircuitBreakerConfig {
            failure_threshold: 2,
            success_threshold: 2,
            timeout: Duration::from_millis(100),
            half_open_max_requests: 3,
        };
        let cb = CircuitBreaker::new(config);

        // Open the circuit
        for _ in 0..2 {
            let _ = cb.call(|| -> Result<(), ()> { Err(()) });
        }

        assert_eq!(cb.state(), CircuitState::Open);

        // Wait for timeout
        std::thread::sleep(Duration::from_millis(150));

        // One after the other, so never more than `half_open_max_requests` at once
        for _ in 0..3 {
            assert!(cb.call(|| -> Result<(), ()> { Ok(()) }).is_ok());
        }

        assert_eq!(cb.state(), CircuitState::Closed);
    }

    #[test]
    fn test_error_that_is_no_fault_changes_nothing() {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 2,
            success_threshold: 2,
            timeout: Duration::ZERO,
            half_open_max_requests: 1,
        });
        let succeed = || cb.call(|| -> Result<(), ()> { Ok(()) }).unwrap().unwrap();
        let fail = || {
            cb.call(|| -> Result<(), ()> { Err(()) })
                .unwrap()
                .unwrap_err()
        };
        let refuse = || {
            for _ in 0..5 {
                let refused = cb.call_counting(|| -> Result<(), ()> { Err(()) }, |_| false);
                assert!(refused.unwrap().is_err());
            }
        };

        // It does not open the circuit, and does not reset the failure count.
        fail();
        refuse();
        assert_eq!(cb.state(), CircuitState::Closed);
        fail();
        assert_eq!(cb.state(), CircuitState::Open);

        // It does not help to close the circuit, and does not open it again.
        refuse();
        assert_eq!(cb.state(), CircuitState::HalfOpen);
        succeed();
        refuse();
        assert_eq!(cb.state(), CircuitState::HalfOpen);
        succeed();
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    /// Returns a circuit breaker that tests recovery with up to two requests at once.
    fn half_open_breaker() -> CircuitBreaker {
        let cb = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 1,
            success_threshold: 2,
            timeout: Duration::ZERO,
            half_open_max_requests: 2,
        });
        let _ = cb.call(|| -> Result<(), ()> { Err(()) });
        cb
    }

    #[test]
    fn test_half_open_limit_counts_running_requests() {
        let cb = half_open_breaker();

        let innermost = cb.call(|| -> Result<_, ()> {
            let second = cb.call(|| -> Result<_, ()> {
                assert_eq!(cb.state(), CircuitState::HalfOpen);
                Ok(cb.call(|| -> Result<(), ()> { Ok(()) }))
            });
            Ok(second.expect("second request at once").unwrap())
        });

        let third = innermost.expect("first request").unwrap();
        assert!(matches!(third, Err(CircuitBreakerError::TooManyRequests)));
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    #[test]
    fn test_half_open_request_that_panics_makes_room_for_others() {
        let cb = half_open_breaker();

        for _ in 0..5 {
            let panicking = || cb.call(|| -> Result<(), ()> { panic!("as expected") });
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(panicking)).is_err());
        }

        for _ in 0..2 {
            assert!(cb.call(|| -> Result<(), ()> { Ok(()) }).is_ok());
        }
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    #[test]
    fn test_circuit_breaker_reset() {
        let config = CircuitBreakerConfig::default();
        let cb = CircuitBreaker::new(config);

        // Open the circuit
        for _ in 0..5 {
            let _ = cb.call(|| -> Result<(), ()> { Err(()) });
        }

        assert_eq!(cb.state(), CircuitState::Open);

        cb.reset();
        assert_eq!(cb.state(), CircuitState::Closed);

        let stats = cb.stats();
        assert_eq!(stats.failure_count, 0);
        assert_eq!(stats.success_count, 0);
    }
}
