#![deny(unsafe_code)]
//! # HSM Metrics & Monitoring
//!
//! - [`MetricsCollector`]: the metrics of the HSM, for Prometheus
//! - [`MetricsExporter`]: an HTTP server that shows them at `/metrics`. `hsm-server` has its own
//! - [`HealthChecker`]: runs health checks of components. `hsm-server` has its own
//!
//! `README.md` lists the metrics and their labels. `prometheus_rules.yml` has alerts on them, and
//! `grafana_dashboard.json` shows them.
//!
//! ## Example
//!
//! ```
//! use hsm_metrics::{Inventory, KeyCount, MetricsCollector, Operation};
//! use std::time::Duration;
//!
//! # fn main() -> Result<(), hsm_metrics::MetricsError> {
//! let metrics = MetricsCollector::new()?;
//!
//! // Count each operation when it ends.
//! metrics.record(&Operation {
//!     name: "sign",
//!     algorithm: "ED25519",
//!     namespace: "production",
//!     error: None,
//!     duration: Duration::from_micros(850),
//! });
//!
//! // Nobody has to count keys and sessions one by one.
//! metrics.show_inventory(|| Inventory {
//!     keys: vec![KeyCount {
//!         namespace: "production".to_string(),
//!         key_type: "ED25519",
//!         state: "active",
//!         count: 150,
//!     }],
//!     sessions: 3,
//! })?;
//!
//! assert_eq!(metrics.gather().len(), 4);
//! # Ok(())
//! # }
//! ```

pub mod collector;
pub mod exporter;
pub mod health;

// Re-export main types for convenience
pub use collector::{
    CardinalityLimiter, Inventory, KeyCount, MetricsCollector, MetricsError, Operation,
};
pub use exporter::{ExporterError, MetricsExporter};
pub use health::{
    ComponentHealth, ConnectivityCheck, HealthCheck, HealthCheckError, HealthChecker, HealthReport,
    HealthStatus, PerformanceCheck,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_module_exports() {
        // Verify that main types are accessible
        let collector = MetricsCollector::new().unwrap();
        let _exporter = MetricsExporter::with_default_addr(collector);
    }
}
