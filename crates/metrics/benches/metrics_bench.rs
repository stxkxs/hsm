use criterion::{criterion_group, criterion_main, Criterion};
use hsm_metrics::{CardinalityLimiter, MetricsCollector, Operation};
use std::hint::black_box;
use std::time::Duration;

const SIGN: Operation = Operation {
    name: "sign",
    algorithm: "RSA2048",
    namespace: "default",
    error: None,
    duration: Duration::from_micros(100),
};

fn bench_record(c: &mut Criterion) {
    let collector = MetricsCollector::new().unwrap();
    c.bench_function("record_success", |b| {
        b.iter(|| collector.record(black_box(&SIGN)))
    });

    let failed = Operation {
        error: Some("not_found"),
        ..SIGN
    };
    c.bench_function("record_failure", |b| {
        b.iter(|| collector.record(black_box(&failed)))
    });
}

fn bench_gather(c: &mut Criterion) {
    let collector = MetricsCollector::new().unwrap();
    for i in 0..10 {
        let namespace = &format!("namespace_{i}");
        collector.record(&Operation { namespace, ..SIGN });
    }
    c.bench_function("gather_metrics", |b| {
        b.iter(|| black_box(collector.gather()))
    });
}

fn bench_cardinality_control(c: &mut Criterion) {
    let limiter = CardinalityLimiter::new(10_000);
    c.bench_function("known_label", |b| {
        b.iter(|| black_box(limiter.bound(black_box("default"), "_other_")));
    });

    c.bench_function("new_label", |b| {
        let mut counter = 0;
        b.iter(|| {
            counter += 1;
            let label = format!("label_{counter}");
            black_box(limiter.bound(&label, "_other_"));
        })
    });
}

criterion_group!(
    benches,
    bench_record,
    bench_gather,
    bench_cardinality_control,
);

criterion_main!(benches);
