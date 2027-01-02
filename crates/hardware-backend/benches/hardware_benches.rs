//! Benchmarks for sealing and unsealing keys with AWS KMS
//!
//! They need the feature `aws-nitro`, AWS credentials and a KMS key (`AWS_REGION`, `KMS_KEY_ARN`).

#[cfg(feature = "aws-nitro")]
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
#[cfg(feature = "aws-nitro")]
use hsm_hardware_backend::{HardwareBackend, NitroConfig, NitroEnclaveBackend, PlaintextKey};
#[cfg(feature = "aws-nitro")]
use std::hint::black_box;

#[cfg(feature = "aws-nitro")]
fn get_test_key(size: usize) -> PlaintextKey {
    PlaintextKey::new(vec![0x42; size])
}

#[cfg(feature = "aws-nitro")]
fn bench_nitro_seal_unseal(c: &mut Criterion) {
    let runtime = tokio::runtime::Runtime::new().unwrap();

    // Note: This benchmark requires valid AWS credentials and KMS access
    // In CI without credentials, it will be skipped

    let config = NitroConfig {
        region: std::env::var("AWS_REGION").unwrap_or_else(|_| "us-east-1".to_string()),
        kms_key_arn: std::env::var("KMS_KEY_ARN")
            .unwrap_or_else(|_| "arn:aws:kms:us-east-1:123456789012:key/test".to_string()),
        enclave_cid: Some(16),
        verify_attestation: false,
        expected_pcrs: None,
    };

    // Try to create backend, skip if not available
    let backend = match runtime.block_on(NitroEnclaveBackend::new(config)) {
        Ok(b) => b,
        Err(_) => {
            eprintln!("Skipping AWS Nitro benchmarks (credentials not available)");
            return;
        }
    };

    let mut group = c.benchmark_group("nitro");

    // Benchmark different key sizes
    for size in [32, 256, 2048] {
        group.throughput(Throughput::Bytes(size as u64));

        group.bench_with_input(BenchmarkId::new("seal_key", size), &size, |b, &s| {
            let key = get_test_key(s);
            b.to_async(&runtime).iter(|| async {
                let sealed = backend.seal_key(black_box(&key)).await.unwrap();
                black_box(sealed)
            });
        });

        // Pre-seal a key for unseal benchmarks
        let key = get_test_key(size);
        let sealed = runtime.block_on(backend.seal_key(&key)).unwrap();

        group.bench_with_input(BenchmarkId::new("unseal_key", size), &size, |b, _| {
            b.to_async(&runtime).iter(|| async {
                let unsealed = backend.unseal_key(black_box(&sealed)).await.unwrap();
                black_box(unsealed)
            });
        });
    }

    group.finish();
}

#[cfg(feature = "aws-nitro")]
criterion_group!(nitro_benches, bench_nitro_seal_unseal);
#[cfg(feature = "aws-nitro")]
criterion_main!(nitro_benches);

#[cfg(not(feature = "aws-nitro"))]
fn main() {
    eprintln!("Enable the feature aws-nitro to run these benchmarks");
}
