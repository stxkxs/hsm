//! Integration tests for the metrics crate

use hsm_metrics::{
    CardinalityLimiter, ComponentHealth, ConnectivityCheck, HealthCheck, HealthChecker,
    HealthStatus, Inventory, KeyCount, MetricsCollector, MetricsExporter, Operation,
    PerformanceCheck,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

const SIGN: Operation = Operation {
    name: "sign",
    algorithm: "ED25519",
    namespace: "default",
    error: None,
    duration: Duration::from_millis(1),
};

/// An alert on a metric that does not exist would never come.
#[test]
fn alerts_dashboard_and_documents_name_the_metrics_that_exist() {
    let metrics = MetricsCollector::new().unwrap();
    metrics.record(&SIGN);
    metrics.record(&Operation {
        error: Some("internal"),
        ..SIGN
    });
    let inventory = || Inventory {
        keys: vec![KeyCount {
            namespace: "default".to_string(),
            key_type: "ED25519",
            state: "active",
            count: 1,
        }],
        sessions: 1,
    };
    metrics.show_inventory(inventory).unwrap();
    let metrics = metrics.gather();
    let exist: BTreeSet<&str> = metrics.iter().map(|metric| metric.name()).collect();

    let named = |text: &'static str| {
        // The groups of the alerts have names too.
        let lines = text.lines().filter(|line| !line.contains("- name: hsm_"));
        let words = lines.flat_map(|line| line.split(|c: char| !c.is_alphanumeric() && c != '_'));
        let names = words.filter(|word| word.starts_with("hsm_"));
        names.map(|name| name.trim_end_matches("_bucket"))
    };
    let documents: BTreeSet<_> = named(include_str!("../README.md")).collect();
    assert_eq!(documents, exist);
    let alerts = named(include_str!("../prometheus_rules.yml"));
    let dashboard = named(include_str!("../grafana_dashboard.json"));
    for name in alerts.chain(dashboard) {
        assert!(exist.contains(name), "there is no {name}");
    }
}

/// Requests run at the same time, and none of them is lost.
#[test]
fn operations_at_the_same_time_are_all_counted() {
    let metrics = MetricsCollector::new().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| (0..1000).for_each(|_| metrics.record(&SIGN)));
        }
    });
    let metrics = metrics.gather();
    let values = |name| {
        let metric = metrics.iter().find(|metric| metric.name() == name);
        metric.unwrap().get_metric().first().unwrap()
    };
    let operations = values("hsm_operations_total").get_counter();
    assert_eq!(operations.value(), 8000.0);
    let durations = values("hsm_operation_duration_seconds").get_histogram();
    assert_eq!(durations.get_sample_count(), 8000);
}

#[tokio::test]
async fn test_metrics_exporter() {
    let collector = MetricsCollector::new().unwrap();
    collector.record(&SIGN);

    // Use port 0 to get a random available port
    let exporter = MetricsExporter::new(collector, "127.0.0.1:0".parse().unwrap());

    // We can't easily test the full server start in a unit test,
    // but we can verify the exporter was created successfully
    assert_eq!(exporter.addr().ip().to_string(), "127.0.0.1");
}

#[test]
fn test_component_health() {
    let healthy = ComponentHealth::healthy("All systems operational");
    assert_eq!(healthy.status, HealthStatus::Healthy);
    assert_eq!(healthy.message, "All systems operational");

    let degraded = ComponentHealth::degraded("Slow response")
        .with_metric("response_time_ms", 150.0)
        .with_metric("error_rate", 0.05);
    assert_eq!(degraded.status, HealthStatus::Degraded);
    assert_eq!(degraded.metrics.len(), 2);

    let unhealthy = ComponentHealth::unhealthy("Service down");
    assert_eq!(unhealthy.status, HealthStatus::Unhealthy);
}

#[test]
fn test_health_report() {
    let mut report = hsm_metrics::HealthReport::new();
    assert_eq!(report.status, HealthStatus::Healthy);
    assert!(report.is_healthy());

    // Add healthy component - should stay healthy
    report.add_component("database", ComponentHealth::healthy("Connected"));
    assert_eq!(report.status, HealthStatus::Healthy);

    // Add degraded component - should become degraded
    report.add_component("cache", ComponentHealth::degraded("Slow"));
    assert_eq!(report.status, HealthStatus::Degraded);
    assert!(!report.is_healthy());

    // Add unhealthy component - should become unhealthy
    report.add_component("storage", ComponentHealth::unhealthy("Offline"));
    assert_eq!(report.status, HealthStatus::Unhealthy);

    assert_eq!(report.components.len(), 3);
}

#[tokio::test]
async fn test_connectivity_check() {
    let mut is_connected = true;
    let check = ConnectivityCheck::new("test-service", move || is_connected);

    let health = check.check().await.unwrap();
    assert_eq!(health.status, HealthStatus::Healthy);

    is_connected = false;
    let check = ConnectivityCheck::new("test-service", move || is_connected);
    let health = check.check().await.unwrap();
    assert_eq!(health.status, HealthStatus::Unhealthy);
}

#[tokio::test]
async fn test_performance_check() {
    // Test healthy performance
    let check = PerformanceCheck::new("fast-service", 100, || Duration::from_millis(50));
    let health = check.check().await.unwrap();
    assert_eq!(health.status, HealthStatus::Healthy);
    assert!(health.metrics.contains_key("response_time_ms"));

    // Test degraded performance
    let check = PerformanceCheck::new("slow-service", 100, || Duration::from_millis(150));
    let health = check.check().await.unwrap();
    assert_eq!(health.status, HealthStatus::Degraded);

    // Test unhealthy performance
    let check = PerformanceCheck::new("very-slow-service", 100, || Duration::from_millis(300));
    let health = check.check().await.unwrap();
    assert_eq!(health.status, HealthStatus::Unhealthy);
}

#[tokio::test]
async fn test_health_checker() {
    let checker = HealthChecker::with_default_interval();

    // Add multiple checks
    let check1 = Arc::new(ConnectivityCheck::new("service1", || true));
    let check2 = Arc::new(ConnectivityCheck::new("service2", || false));
    let check3 = Arc::new(PerformanceCheck::new("service3", 100, || {
        Duration::from_millis(50)
    }));

    checker.add_check(check1).await;
    checker.add_check(check2).await;
    checker.add_check(check3).await;

    // Run checks
    let report = checker.run_checks().await;

    // Overall status should be unhealthy because service2 is down
    assert_eq!(report.status, HealthStatus::Unhealthy);
    assert_eq!(report.components.len(), 3);

    // Verify we can get the last report
    let last_report = checker.get_last_report().await;
    assert!(last_report.is_some());
}

#[tokio::test]
async fn test_health_status_serialization() {
    let healthy = ComponentHealth::healthy("OK");
    let json = serde_json::to_string(&healthy).unwrap();
    assert!(json.contains("\"status\":\"healthy\""));

    let degraded = ComponentHealth::degraded("Slow");
    let json = serde_json::to_string(&degraded).unwrap();
    assert!(json.contains("\"status\":\"degraded\""));

    let unhealthy = ComponentHealth::unhealthy("Down");
    let json = serde_json::to_string(&unhealthy).unwrap();
    assert!(json.contains("\"status\":\"unhealthy\""));
}

#[test]
fn test_cardinality_limiter() {
    let limiter = CardinalityLimiter::new(5);

    // Add labels up to limit
    assert!(limiter.check_label("label1").is_ok());
    assert!(limiter.check_label("label2").is_ok());
    assert!(limiter.check_label("label3").is_ok());
    assert!(limiter.check_label("label4").is_ok());
    assert!(limiter.check_label("label5").is_ok());

    // Should allow duplicate labels
    assert!(limiter.check_label("label1").is_ok());
    assert!(limiter.check_label("label2").is_ok());

    // Should reject new label when at limit
    assert!(limiter.check_label("label6").is_err());

    // Verify cardinality
    assert_eq!(limiter.current_cardinality(), 5);
}
