//! Timing side-channel tests, after "Dude, is my code constant time?" (Reparaz, Balasch and
//! Verbauwhede, 2017).
//!
//! Each test times one operation on two classes of input, in random order, and compares the two
//! groups of timings with Welch's t-test. A t value of 4.5 or more, in either direction, means that
//! the time depends on the class.
//!
//! One round can cross that limit by chance on a busy machine, but a real difference crosses it
//! every time. A test therefore fails only when all [`ROUNDS`] rounds cross it.
//!
//! A pass means that this many timings on this machine showed no difference. It proves nothing about
//! other processors, compilers or inputs.
//!
//! The optimiser can add a branch that the source does not have, so only optimised code is worth
//! timing. The workspace manifest compiles this crate with `opt-level = 3` in every build for that
//! reason, and `cargo test --release` times it exactly as it ships.

use std::hint::black_box;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use hsm_crypto_engine::constant_time::{ct_compare, ct_select, ct_verify_signature, ct_verify_tag};
use hsm_crypto_engine::symmetric::aes_gcm::AesGcmEngine;
use hsm_crypto_engine::KeyMaterial;
use rand::Rng;

/// Timings in one round, split at random between the two classes.
const TIMINGS: usize = 100_000;
/// Rounds that must all show a difference before a test fails.
const ROUNDS: usize = 3;
/// The t value from which dudect calls two groups of timings different.
const T_LIMIT: f64 = 4.5;
/// How many times the slow end of the timings is cut off before comparing the rest.
const CROPS: usize = 100;
/// The fewest timings of one class that are compared.
const MIN_TIMINGS: usize = 1_000;

#[derive(Clone, Copy, PartialEq)]
enum Class {
    Left,
    Right,
}

/// Fails if the time that `operation` takes depends on the class of its input.
fn assert_constant_time<I, T>(input: impl Fn(Class) -> I, operation: impl Fn(&I) -> T) {
    if let Some(t) = find_difference(input, operation) {
        panic!("the time depends on the class of the input: t = {t:.1?}, limit {T_LIMIT}");
    }
}

/// Returns the t value of each round if all of them show a difference between the classes.
fn find_difference<I, T>(
    input: impl Fn(Class) -> I,
    operation: impl Fn(&I) -> T,
) -> Option<Vec<f64>> {
    // Tests run in parallel. Timing one at a time keeps them from disturbing each other.
    static TIMING: Mutex<()> = Mutex::new(());
    let _guard = TIMING.lock().unwrap_or_else(PoisonError::into_inner);

    let mut rounds = Vec::with_capacity(ROUNDS);
    for round in 1..=ROUNDS {
        let t = max_t(&time(&input, &operation));
        println!("round {round}: t = {t:+.2}");
        if t.abs() < T_LIMIT {
            return None;
        }
        rounds.push(t);
    }
    Some(rounds)
}

/// Times `operation` on inputs of both classes in random order, in nanoseconds.
fn time<I, T>(input: impl Fn(Class) -> I, operation: impl Fn(&I) -> T) -> Vec<(Class, f64)> {
    let mut rng = rand::thread_rng();
    // Making every input first keeps that work out of the timings.
    let inputs: Vec<(Class, I)> = (0..TIMINGS)
        .map(|_| if rng.gen() { Class::Left } else { Class::Right })
        .map(|class| (class, input(class)))
        .collect();

    inputs
        .iter()
        .map(|(class, input)| {
            let start = Instant::now();
            let output = black_box(operation(black_box(input)));
            let elapsed = start.elapsed();
            drop(output);
            (*class, elapsed.as_nanos() as f64)
        })
        .collect()
}

/// Returns the t value furthest from zero, over all timings and over each crop of them.
///
/// Interrupts make a few timings very slow. Cropping the slow end shows differences that those
/// timings would hide.
fn max_t(timings: &[(Class, f64)]) -> f64 {
    let mut sorted: Vec<f64> = timings.iter().map(|(_, time)| *time).collect();
    sorted.sort_by(f64::total_cmp);

    (1..=CROPS)
        .map(|crop| 1.0 - 0.5_f64.powf(10.0 * crop as f64 / CROPS as f64))
        .map(|quantile| sorted[(quantile * sorted.len() as f64) as usize])
        .chain([f64::INFINITY])
        .map(|limit| welch_t(timings, limit))
        .fold(0.0, |max: f64, t| if t.abs() > max.abs() { t } else { max })
}

/// Welch's t value for the timings below `limit`, or 0 if one class has too few of them.
fn welch_t(timings: &[(Class, f64)], limit: f64) -> f64 {
    let stats = |class: Class| {
        let times = timings
            .iter()
            .filter(|(c, time)| *c == class && *time < limit)
            .map(|(_, time)| *time);
        let count = times.clone().count() as f64;
        let mean = times.clone().sum::<f64>() / count;
        let variance = times.map(|time| (time - mean).powi(2)).sum::<f64>() / (count - 1.0);
        (count, mean, variance)
    };
    let (left_count, left_mean, left_variance) = stats(Class::Left);
    let (right_count, right_mean, right_variance) = stats(Class::Right);

    if left_count.min(right_count) < MIN_TIMINGS as f64 {
        return 0.0;
    }
    (left_mean - right_mean) / (left_variance / left_count + right_variance / right_count).sqrt()
}

/// Copies `bytes` and flips every bit of the byte at `position`.
fn flip(bytes: &[u8], position: usize) -> Vec<u8> {
    let mut flipped = bytes.to_vec();
    flipped[position] ^= 0xFF;
    flipped
}

/// The control: a comparison that stops at the first difference has to be caught. If it is not, the
/// measurement sees nothing and the other tests pass for no reason.
#[test]
fn test_early_exit_is_detected() {
    #[inline(never)]
    fn early_exit_compare(a: &[u8], b: &[u8]) -> bool {
        a.iter().zip(b).all(|(a, b)| a == b)
    }

    let reference = [0xAA; 64];
    let difference = find_difference(
        |class| match class {
            Class::Left => flip(&reference, 0),
            Class::Right => flip(&reference, 63),
        },
        |data| early_exit_compare(&reference, data),
    );
    assert!(difference.is_some(), "the measurement misses an early exit");
}

/// `welch_t` gives the value worked out by hand, and leaves out a class with too few timings.
#[test]
fn test_welch_t() {
    // Means 1 and 2, both variances n / (n - 1) with n = 1000, so t = -1 / sqrt(2 / 999).
    let timings: Vec<(Class, f64)> = (0..MIN_TIMINGS)
        .flat_map(|i| {
            let spread = if i % 2 == 0 { -1.0 } else { 1.0 };
            [(Class::Left, 1.0 + spread), (Class::Right, 2.0 + spread)]
        })
        .collect();
    let expected = -(999.0_f64 / 2.0).sqrt();
    assert!((welch_t(&timings, f64::INFINITY) - expected).abs() < 1e-9);
    assert_eq!(welch_t(&timings, 1.5), 0.0);
}

/// Tags that match and tags that differ in one random byte.
#[test]
fn test_ct_compare_tags() {
    assert_constant_time(
        |class| {
            let expected: [u8; 16] = rand::random();
            let received = match class {
                Class::Left => expected.to_vec(),
                Class::Right => flip(&expected, rand::thread_rng().gen_range(0..16)),
            };
            (expected, received)
        },
        |(expected, received)| ct_compare(expected, received),
    );
}

/// A difference in the first byte and one in the last byte.
#[test]
fn test_ct_compare_diff_position() {
    let reference = [0xAA; 64];
    assert_constant_time(
        |class| match class {
            Class::Left => flip(&reference, 0),
            Class::Right => flip(&reference, 63),
        },
        |data| ct_compare(&reference, data),
    );
}

/// Different lengths, with contents that agree or differ from the first byte on.
///
/// `ct_compare` treats lengths as public and returns early when they differ. That must not show
/// anything about the contents.
#[test]
fn test_ct_compare_different_lengths() {
    let short = [0xAA; 16];
    let long = [0xAA; 64];
    assert_constant_time(
        |class| match class {
            Class::Left => long.to_vec(),
            Class::Right => flip(&long, 0),
        },
        |long| ct_compare(&short, long),
    );
}

/// A tag with one wrong bit and a tag with every bit wrong.
#[test]
fn test_ct_verify_tag_hamming_distance() {
    let expected = [0xAA; 16];
    assert_constant_time(
        |class| match class {
            Class::Left => {
                let mut tag = expected.to_vec();
                tag[0] ^= 0x01;
                tag
            }
            Class::Right => expected.iter().map(|byte| byte ^ 0xFF).collect(),
        },
        |received| ct_verify_tag(&expected, received),
    );
}

/// A difference in the first half (r) and one in the second half (s) of an ECDSA P-256 signature.
#[test]
fn test_ct_verify_signature() {
    let expected = [0x12; 64];
    assert_constant_time(
        |class| match class {
            Class::Left => flip(&expected, 0),
            Class::Right => flip(&expected, 63),
        },
        |received| ct_verify_signature(&expected, received),
    );
}

/// A true and a false condition.
#[test]
fn test_ct_select() {
    assert_constant_time(
        |class| (class == Class::Left, vec![0xAA; 32], vec![0xBB; 32]),
        |(condition, a, b)| ct_select(*condition, a, b),
    );
}

/// Forged AES-GCM tags that are wrong in the first byte and in the last byte.
///
/// How long a rejection takes must not show how close a forged tag is. Accepting a valid tag takes
/// longer, because the message is then decrypted, but the caller learns that outcome anyway.
#[test]
fn test_aes_gcm_tag_verification() {
    let key = KeyMaterial::from_bytes(vec![0x42; 32]);
    let sealed = AesGcmEngine::encrypt_aes256(&key, b"test_message_for_timing_analysis", None)
        .expect("encryption should succeed");
    let first_tag_byte = sealed.len() - 16;
    let last_tag_byte = sealed.len() - 1;
    for position in [first_tag_byte, last_tag_byte] {
        assert!(AesGcmEngine::decrypt_aes256(&key, &flip(&sealed, position), None).is_err());
    }

    assert_constant_time(
        |class| match class {
            Class::Left => flip(&sealed, first_tag_byte),
            Class::Right => flip(&sealed, last_tag_byte),
        },
        |forged| AesGcmEngine::decrypt_aes256(&key, forged, None),
    );
}
