//! The metrics of the HSM
//!
//! Each of them has a value that the server counts or measures. Without that, a metric would be
//! zero, which looks like a good value, and an alarm on it would never come.

use prometheus::core::{Collector, Desc};
use prometheus::{
    proto::MetricFamily, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, IntGaugeVec, Opts,
    Registry,
};
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum MetricsError {
    #[error("Failed to register metric: {0}")]
    Registration(#[from] prometheus::Error),
    #[error("Cardinality limit exceeded: {max} max, attempted to add label '{label}'")]
    CardinalityExceeded { max: usize, label: String },
}

pub type Result<T> = std::result::Result<T, MetricsError>;

/// Cardinality limiter to prevent metric explosion.
///
/// # The Cardinality Problem
///
/// In Prometheus-style metrics, each unique combination of label values creates a new time series.
/// High-cardinality labels (like user IDs, request IDs, IP addresses) can create millions of series,
/// causing:
///
/// - **Memory Exhaustion**: Prometheus stores all series in memory
/// - **Query Slowdown**: More series = slower queries
/// - **Storage Bloat**: Disk usage grows linearly with cardinality
/// - **Cost Increase**: Cloud monitoring costs are often per-series
///
/// # How This Limiter Works
///
/// The limiter tracks unique label combinations and rejects new labels after hitting the limit:
///
/// ```text
/// Label Stream:
/// - "namespace=prod" → New label, count=1 ✓
/// - "namespace=dev" → New label, count=2 ✓
/// - "namespace=staging" → New label, count=3 ✓
/// ... (up to max_cardinality)
/// - "namespace=test" → Limit reached, rejected ✗
/// ```
///
/// # Recommended Limits
///
/// - **Low-cardinality labels**: No limit needed
///   - Examples: operation_type (sign/verify/encrypt/decrypt)
///   - Typical values: 4-10 unique values
///
/// - **Medium-cardinality labels**: Limit to 100-1000
///   - Examples: namespace, key_type, error_code
///   - Typical values: 10-100 unique values
///
/// - **High-cardinality labels**: Avoid or heavily limit (10-100)
///   - Examples: key_id (if many keys), user_id
///   - Typical values: 1000+ unique values
///   - Better approach: Use aggregation
///
/// # Examples
///
/// Basic usage:
///
/// ```
/// use hsm_metrics::CardinalityLimiter;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Limit to 1000 unique namespace values
/// let limiter = CardinalityLimiter::new(1000);
///
/// // Check if label is allowed
/// limiter.check_label("production")?;  // OK
/// limiter.check_label("development")?;  // OK
///
/// // ... 998 more labels ...
///
/// // This will fail if limit exceeded
/// match limiter.check_label("namespace-1001") {
///     Ok(_) => println!("Label accepted"),
///     Err(e) => println!("Label rejected: {}", e),
/// }
///
/// // Check current usage
/// println!("Current cardinality: {}", limiter.current_cardinality());
/// # Ok(())
/// # }
/// ```
///
/// # Best Practices
///
/// - **Set Conservative Limits**: Start low (100-500), increase if needed
/// - **Use Fixed Labels**: Prefer bounded label sets (e.g., environment, region)
/// - **Aggregate High-Cardinality Data**: Log detailed info, metric aggregates
#[derive(Clone)]
pub struct CardinalityLimiter {
    max_cardinality: usize,
    current_labels: Arc<RwLock<HashSet<String>>>,
}

impl CardinalityLimiter {
    /// Creates a new cardinality limiter with the specified maximum.
    ///
    /// # Arguments
    ///
    /// * `max_cardinality` - Maximum number of unique label values allowed
    ///
    /// # Examples
    ///
    /// ```
    /// use hsm_metrics::CardinalityLimiter;
    ///
    /// let limiter = CardinalityLimiter::new(1000);
    /// ```
    pub fn new(max_cardinality: usize) -> Self {
        Self {
            max_cardinality,
            current_labels: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    /// Checks if a label value is allowed (under the cardinality limit).
    ///
    /// # Arguments
    ///
    /// * `label` - The label value to check
    ///
    /// # Returns
    ///
    /// - `Ok(())` if the label is allowed (either already seen or under limit)
    /// - `Err(MetricsError::CardinalityExceeded)` if adding this label would exceed the limit
    ///
    /// # Examples
    ///
    /// ```
    /// use hsm_metrics::CardinalityLimiter;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let limiter = CardinalityLimiter::new(2);
    ///
    /// limiter.check_label("value1")?;  // OK - first value
    /// limiter.check_label("value1")?;  // OK - already seen
    /// limiter.check_label("value2")?;  // OK - second value
    ///
    /// // This will fail - would be third unique value
    /// assert!(limiter.check_label("value3").is_err());
    /// # Ok(())
    /// # }
    /// ```
    pub fn check_label(&self, label: &str) -> Result<()> {
        let labels = self.current_labels.read().unwrap();
        if labels.contains(label) {
            return Ok(());
        }
        drop(labels);

        let mut labels = self.current_labels.write().unwrap();
        if labels.len() >= self.max_cardinality {
            return Err(MetricsError::CardinalityExceeded {
                max: self.max_cardinality,
                label: label.to_string(),
            });
        }

        labels.insert(label.to_string());
        Ok(())
    }

    /// Coerce a label value into the bounded set: returns the input if it's already tracked
    /// or fits under the cardinality cap, otherwise returns the `overflow` sentinel.
    ///
    /// Use this instead of [`check_label`] when you want guarantees against unbounded
    /// Prometheus series growth: rejected labels collapse into a single overflow bucket
    /// rather than producing errors.
    ///
    /// [`check_label`]: Self::check_label
    pub fn bound<'a>(&self, label: &'a str, overflow: &'a str) -> &'a str {
        // Fast path: label already tracked.
        if self.current_labels.read().unwrap().contains(label) {
            return label;
        }
        let mut labels = self.current_labels.write().unwrap();
        if labels.contains(label) {
            return label;
        }
        if labels.len() >= self.max_cardinality {
            return overflow;
        }
        labels.insert(label.to_string());
        label
    }

    /// Returns the current number of unique labels seen.
    ///
    /// # Examples
    ///
    /// ```
    /// use hsm_metrics::CardinalityLimiter;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let limiter = CardinalityLimiter::new(100);
    ///
    /// assert_eq!(limiter.current_cardinality(), 0);
    ///
    /// limiter.check_label("value1")?;
    /// assert_eq!(limiter.current_cardinality(), 1);
    ///
    /// limiter.check_label("value1")?;  // Same value, no increase
    /// assert_eq!(limiter.current_cardinality(), 1);
    ///
    /// limiter.check_label("value2")?;
    /// assert_eq!(limiter.current_cardinality(), 2);
    /// # Ok(())
    /// # }
    /// ```
    pub fn current_cardinality(&self) -> usize {
        self.current_labels.read().unwrap().len()
    }
}

/// How many namespaces have labels of their own
const MAX_NAMESPACES: usize = 10_000;

/// The label of all other namespaces
const OTHER_NAMESPACES: &str = "_other_";

/// Upper limits of the duration, in seconds, for which the histogram has a number each
const DURATIONS: [f64; 17] = [
    0.000_001, 0.000_010, 0.000_050, 0.000_100, 0.000_500, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1,
    0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Something that a client wanted the HSM to do, and what became of it
///
/// Each new label takes memory, here and in Prometheus. Most labels are `&'static str`, so that no
/// client can make them up. The namespaces are limited.
#[derive(Debug, Clone, Copy)]
pub struct Operation<'a> {
    /// What it is, for example `sign`
    pub name: &'static str,
    /// The type of the key that it used. Empty if it failed or needs no key
    pub algorithm: &'static str,
    /// The client's namespace. Empty if the client is not signed in
    pub namespace: &'a str,
    /// Why it failed. `None` if it succeeded
    pub error: Option<&'static str>,
    /// How long the client waited
    pub duration: Duration,
}

/// Keys with the same namespace, type and state
#[derive(Debug, Clone)]
pub struct KeyCount {
    pub namespace: String,
    pub key_type: &'static str,
    pub state: &'static str,
    pub count: usize,
}

/// What the HSM has at the moment
#[derive(Debug, Clone, Default)]
pub struct Inventory {
    pub keys: Vec<KeyCount>,
    pub sessions: usize,
}

/// The metrics of one HSM. All clones have the same.
#[derive(Clone)]
pub struct MetricsCollector {
    registry: Registry,
    operations: IntCounterVec,
    errors: IntCounterVec,
    durations: HistogramVec,
    namespaces: CardinalityLimiter,
}

impl MetricsCollector {
    pub fn new() -> Result<Self> {
        let operations = IntCounterVec::new(
            Opts::new("hsm_operations_total", "Operations that clients asked for"),
            &["operation", "algorithm", "namespace", "status"],
        )?;
        let errors = IntCounterVec::new(
            Opts::new("hsm_operation_errors_total", "Operations that failed"),
            &["operation", "error_type"],
        )?;
        let durations = HistogramVec::new(
            HistogramOpts::new(
                "hsm_operation_duration_seconds",
                "How long clients waited for an operation",
            )
            .buckets(DURATIONS.to_vec()),
            &["operation", "algorithm"],
        )?;

        let registry = Registry::new();
        registry.register(Box::new(operations.clone()))?;
        registry.register(Box::new(errors.clone()))?;
        registry.register(Box::new(durations.clone()))?;
        Ok(Self {
            registry,
            operations,
            errors,
            durations,
            namespaces: CardinalityLimiter::new(MAX_NAMESPACES),
        })
    }

    /// Count an operation.
    pub fn record(&self, operation: &Operation<'_>) {
        let Operation {
            name, algorithm, ..
        } = *operation;
        let namespace = self.namespaces.bound(operation.namespace, OTHER_NAMESPACES);
        let status = match operation.error {
            None => "success",
            Some(error) => {
                self.errors.with_label_values(&[name, error]).inc();
                "failure"
            }
        };
        self.operations
            .with_label_values(&[name, algorithm, namespace, status])
            .inc();
        self.durations
            .with_label_values(&[name, algorithm])
            .observe(operation.duration.as_secs_f64());
    }

    /// Also show how many keys and sessions there are. `inventory` is called each time somebody
    /// asks for the metrics, so the numbers can't differ from what the HSM really has.
    pub fn show_inventory(
        &self,
        inventory: impl Fn() -> Inventory + Send + Sync + 'static,
    ) -> Result<()> {
        let metrics = InventoryMetrics {
            inventory,
            keys: IntGaugeVec::new(
                Opts::new("hsm_keys_total", "Keys in the HSM"),
                &["namespace", "type", "state"],
            )?,
            sessions: IntGauge::new("hsm_active_sessions", "Sessions that are open")?,
            namespaces: self.namespaces.clone(),
            collecting: Mutex::default(),
        };
        self.registry.register(Box::new(metrics))?;
        Ok(())
    }

    /// Gather all metrics
    pub fn gather(&self) -> Vec<MetricFamily> {
        self.registry.gather()
    }
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self::new().expect("Failed to create default metrics collector")
    }
}

/// See [`MetricsCollector::show_inventory`]
struct InventoryMetrics<F> {
    inventory: F,
    keys: IntGaugeVec,
    sessions: IntGauge,
    namespaces: CardinalityLimiter,
    /// Held while the numbers are replaced. Otherwise, another reader could see only some of them.
    collecting: Mutex<()>,
}

impl<F: Fn() -> Inventory + Send + Sync> Collector for InventoryMetrics<F> {
    fn desc(&self) -> Vec<&Desc> {
        [self.keys.desc(), self.sessions.desc()].concat()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let Inventory { keys, sessions } = (self.inventory)();
        let _only_one = self
            .collecting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.keys.reset();
        for key in &keys {
            let namespace = self.namespaces.bound(&key.namespace, OTHER_NAMESPACES);
            self.keys
                .with_label_values(&[namespace, key.key_type, key.state])
                .add(number(key.count));
        }
        self.sessions.set(number(sessions));
        [self.keys.collect(), self.sessions.collect()].concat()
    }
}

fn number(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::TextEncoder;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The metrics as Prometheus reads them, without the comments
    fn lines(metrics: &MetricsCollector) -> Vec<String> {
        let text = TextEncoder::new().encode_to_string(&metrics.gather());
        let text = text.unwrap();
        let lines = text.lines().filter(|line| !line.starts_with('#'));
        lines.map(str::to_string).collect()
    }

    fn keys(namespace: &str, state: &'static str, count: usize) -> KeyCount {
        KeyCount {
            namespace: namespace.to_string(),
            key_type: "ED25519",
            state,
            count,
        }
    }

    const SIGN: Operation = Operation {
        name: "sign",
        algorithm: "ED25519",
        namespace: "team-a",
        error: None,
        duration: Duration::from_millis(20),
    };

    #[test]
    fn each_operation_has_a_status_and_each_failure_a_reason() {
        let metrics = MetricsCollector::new().unwrap();
        assert_eq!(metrics.gather().len(), 0);

        metrics.record(&SIGN);
        metrics.record(&SIGN);
        metrics.record(&Operation {
            algorithm: "",
            error: Some("not_found"),
            duration: Duration::from_secs(11),
            ..SIGN
        });
        let lines = lines(&metrics);
        for line in [
            r#"hsm_operations_total{algorithm="ED25519",namespace="team-a",operation="sign",status="success"} 2"#,
            r#"hsm_operations_total{algorithm="",namespace="team-a",operation="sign",status="failure"} 1"#,
            r#"hsm_operation_errors_total{error_type="not_found",operation="sign"} 1"#,
            r#"hsm_operation_duration_seconds_bucket{algorithm="ED25519",operation="sign",le="0.01"} 0"#,
            r#"hsm_operation_duration_seconds_bucket{algorithm="ED25519",operation="sign",le="0.025"} 2"#,
            r#"hsm_operation_duration_seconds_sum{algorithm="ED25519",operation="sign"} 0.04"#,
            r#"hsm_operation_duration_seconds_count{algorithm="ED25519",operation="sign"} 2"#,
            r#"hsm_operation_duration_seconds_bucket{algorithm="",operation="sign",le="10"} 0"#,
            r#"hsm_operation_duration_seconds_bucket{algorithm="",operation="sign",le="+Inf"} 1"#,
        ] {
            assert!(lines.iter().any(|l| l == line), "no {line} in {lines:#?}");
        }
    }

    /// Only the keys and sessions that are there now have a number.
    #[test]
    fn the_inventory_is_counted_again_for_each_reader() {
        let metrics = MetricsCollector::new().unwrap();
        let readers = AtomicUsize::new(0);
        let inventory = move || match readers.fetch_add(1, Ordering::Relaxed) {
            0 => Inventory {
                keys: vec![keys("team-a", "active", 3), keys("team-b", "active", 1)],
                sessions: 2,
            },
            1 => Inventory {
                keys: vec![keys("team-a", "deactivated", 4)],
                sessions: 1,
            },
            _ => Inventory::default(),
        };
        metrics.show_inventory(inventory).unwrap();

        let expected = [
            "hsm_active_sessions 2",
            r#"hsm_keys_total{namespace="team-a",state="active",type="ED25519"} 3"#,
            r#"hsm_keys_total{namespace="team-b",state="active",type="ED25519"} 1"#,
        ];
        assert_eq!(lines(&metrics), expected);
        let expected = [
            "hsm_active_sessions 1",
            r#"hsm_keys_total{namespace="team-a",state="deactivated",type="ED25519"} 4"#,
        ];
        assert_eq!(lines(&metrics), expected);
        assert_eq!(lines(&metrics), ["hsm_active_sessions 0"]);
    }

    /// Several Prometheus servers can ask at the same time.
    #[test]
    fn readers_at_the_same_time_see_all_keys() {
        let metrics = MetricsCollector::new().unwrap();
        let namespaces: Vec<String> = (0..50).map(|n| format!("team-{n}")).collect();
        let inventory = move || Inventory {
            keys: namespaces.iter().map(|n| keys(n, "active", 1)).collect(),
            sessions: 0,
        };
        metrics.show_inventory(inventory).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..50 {
                        assert_eq!(lines(&metrics).len(), 51);
                    }
                });
            }
        });
    }

    /// The labels of namespaces can't fill the memory.
    #[test]
    fn namespaces_above_the_limit_are_counted_together() {
        let mut metrics = MetricsCollector::new().unwrap();
        metrics.namespaces = CardinalityLimiter::new(1);
        let inventory = || Inventory {
            keys: ["team-a", "team-b", "team-c"]
                .map(|n| keys(n, "active", 2))
                .to_vec(),
            sessions: 0,
        };
        metrics.show_inventory(inventory).unwrap();
        for namespace in ["team-a", "team-b", "team-c"] {
            metrics.record(&Operation { namespace, ..SIGN });
        }
        let lines = lines(&metrics);
        for line in [
            r#"hsm_operations_total{algorithm="ED25519",namespace="team-a",operation="sign",status="success"} 1"#,
            r#"hsm_operations_total{algorithm="ED25519",namespace="_other_",operation="sign",status="success"} 2"#,
            r#"hsm_keys_total{namespace="team-a",state="active",type="ED25519"} 2"#,
            r#"hsm_keys_total{namespace="_other_",state="active",type="ED25519"} 4"#,
        ] {
            assert!(lines.iter().any(|l| l == line), "no {line} in {lines:#?}");
        }
    }
}
