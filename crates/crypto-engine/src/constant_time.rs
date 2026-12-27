//! Comparing, selecting and wiping secret bytes.
//!
//! Comparison and selection are built on the `subtle` crate, so that their timing does not depend
//! on the bytes. Lengths are public: slices of different lengths are refused straight away.
//!
//! # Verification
//!
//! `tests/timing_tests.rs` times these functions and fails if the bytes or the condition show in
//! the timings. `docs/constant-time-guarantees.md` lists what is tested and what is not.
//!
//! # References
//!
//! - "FaCT: A DSL for Timing-Sensitive Computation" (Cauligi et al., 2019)
//! - "CT-Wasm: Type-Driven Secure Cryptography" (Watt et al., 2018)
//! - RUSTSEC-2023-0071: Marvin Attack on RSA PKCS#1 v1.5 (`rsa` 0.10 includes the mitigations)

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Compares two byte slices in constant time.
///
/// This function takes time proportional to the length of the slices,
/// independent of where the first difference occurs.
///
/// # Arguments
///
/// * `a` - First byte slice
/// * `b` - Second byte slice
///
/// # Returns
///
/// `true` if slices are equal in both length and content, `false` otherwise
///
/// # Security
///
/// - Execution time depends only on slice length, not on content
/// - No early return on first difference (prevents timing attacks)
/// - Uses `subtle::ConstantTimeEq` for comparison
///
/// # Examples
///
/// ```
/// use hsm_crypto_engine::constant_time::ct_compare;
///
/// let a = b"secret_signature_tag_value_123";
/// let b = b"secret_signature_tag_value_123";
/// assert!(ct_compare(a, b));
///
/// let c = b"different_value_456789012345678";
/// assert!(!ct_compare(a, c));
/// ```
#[inline(never)] // Keeps the optimiser from tailoring the code to a caller
pub fn ct_compare(a: &[u8], b: &[u8]) -> bool {
    // Lengths are public
    if a.len() != b.len() {
        return false;
    }

    // Use subtle crate's constant-time comparison
    a.ct_eq(b).into()
}

/// Verifies an authentication tag in constant time.
///
/// For AEAD schemes, where tag verification must not leak which byte differs. AES-GCM decryption
/// does not call this function: the `aes-gcm` crate compares its own tags.
///
/// # Arguments
///
/// * `expected_tag` - The expected authentication tag
/// * `received_tag` - The received authentication tag to verify
///
/// # Returns
///
/// `true` if tags match exactly, `false` otherwise
///
/// # Security
///
/// - Timing independent of tag content or position of mismatch
///
/// # Examples
///
/// ```
/// use hsm_crypto_engine::constant_time::ct_verify_tag;
///
/// let expected = &[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
/// let received = &[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
/// assert!(ct_verify_tag(expected, received));
///
/// let tampered = &[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xFF];
/// assert!(!ct_verify_tag(expected, tampered));
/// ```
#[inline(never)] // Keeps the optimiser from tailoring the code to a caller
pub fn ct_verify_tag(expected_tag: &[u8], received_tag: &[u8]) -> bool {
    ct_compare(expected_tag, received_tag)
}

/// Compares the bytes of two signatures in constant time.
///
/// This does not verify a signature: that takes the message and the public key.
///
/// # Arguments
///
/// * `expected_sig` - The expected signature bytes
/// * `received_sig` - The received signature bytes to compare
///
/// # Returns
///
/// `true` if signatures match exactly, `false` otherwise
///
/// # Security
///
/// - Timing independent of signature content or position of mismatch
#[inline(never)] // Keeps the optimiser from tailoring the code to a caller
pub fn ct_verify_signature(expected_sig: &[u8], received_sig: &[u8]) -> bool {
    ct_compare(expected_sig, received_sig)
}

/// Performs constant-time selection between two byte slices.
///
/// Selects `a` if `condition` is true, otherwise selects `b`.
/// The selection is performed in constant time regardless of the condition value.
///
/// # Arguments
///
/// * `condition` - Selection condition
/// * `a` - First option (selected if condition is true)
/// * `b` - Second option (selected if condition is false)
///
/// # Returns
///
/// Copy of selected slice
///
/// # Panics
///
/// Panics if `a` and `b` have different lengths
///
/// # Security
///
/// - Time independent of condition value
/// - Time independent of position of differences between a and b
/// - No branch on the condition: `subtle::Choice` hides from the optimiser that it is a boolean
///
/// # Examples
///
/// ```
/// use hsm_crypto_engine::constant_time::ct_select;
///
/// let a = b"option_a";
/// let b = b"option_b";
///
/// let selected_true = ct_select(true, a, b);
/// assert_eq!(selected_true, a);
///
/// let selected_false = ct_select(false, a, b);
/// assert_eq!(selected_false, b);
/// ```
#[inline(never)] // Keeps the optimiser from tailoring the code to a caller
pub fn ct_select(condition: bool, a: &[u8], b: &[u8]) -> Vec<u8> {
    assert_eq!(a.len(), b.len(), "ct_select requires equal-length inputs");

    let choose_a = Choice::from(u8::from(condition));
    a.iter()
        .zip(b)
        .map(|(a, b)| u8::conditional_select(b, a, choose_a))
        .collect()
}

/// Zeroes a byte slice in a way that won't be optimized away by the compiler.
///
/// This is a wrapper around `zeroize` for explicit use in security-critical contexts.
///
/// # Arguments
///
/// * `data` - Mutable byte slice to zero
///
/// # Security
///
/// - Guaranteed not to be optimized away
/// - Ensures sensitive data is cleared from memory
/// - Uses compiler fences to prevent reordering
///
/// # Examples
///
/// ```
/// use hsm_crypto_engine::constant_time::ct_zero;
///
/// let mut sensitive_data = vec![0x42; 32];
/// ct_zero(&mut sensitive_data);
/// assert_eq!(sensitive_data, vec![0x00; 32]);
/// ```
#[inline(never)] // Prevent inlining to avoid optimization
pub fn ct_zero(data: &mut [u8]) {
    use zeroize::Zeroize;
    data.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ct_compare_equal() {
        let a = b"test_data_12345678";
        let b = b"test_data_12345678";
        assert!(ct_compare(a, b));
    }

    #[test]
    fn test_ct_compare_different() {
        let a = b"test_data_12345678";
        let b = b"test_data_87654321";
        assert!(!ct_compare(a, b));
    }

    #[test]
    fn test_ct_compare_different_length() {
        let a = b"short";
        let b = b"much_longer";
        assert!(!ct_compare(a, b));
    }

    #[test]
    fn test_ct_verify_tag_valid() {
        let tag = &[0xAA; 16]; // 128-bit tag
        assert!(ct_verify_tag(tag, tag));
    }

    #[test]
    fn test_ct_verify_tag_invalid() {
        let expected = &[0xAA; 16];
        let received = &[0xBB; 16];
        assert!(!ct_verify_tag(expected, received));
    }

    #[test]
    fn test_ct_verify_tag_first_byte_differs() {
        let expected = &[0xFF, 0x00, 0x00, 0x00];
        let received = &[0x00, 0x00, 0x00, 0x00];
        assert!(!ct_verify_tag(expected, received));
    }

    #[test]
    fn test_ct_verify_tag_last_byte_differs() {
        let expected = &[0x00, 0x00, 0x00, 0xFF];
        let received = &[0x00, 0x00, 0x00, 0x00];
        assert!(!ct_verify_tag(expected, received));
    }

    #[test]
    fn test_ct_select_true() {
        let a = b"option_a";
        let b = b"option_b";
        let result = ct_select(true, a, b);
        assert_eq!(result.as_slice(), a);
    }

    #[test]
    fn test_ct_select_false() {
        let a = b"option_a";
        let b = b"option_b";
        let result = ct_select(false, a, b);
        assert_eq!(result.as_slice(), b);
    }

    #[test]
    #[should_panic(expected = "ct_select requires equal-length inputs")]
    fn test_ct_select_different_lengths() {
        let a = b"short";
        let b = b"much_longer";
        let _ = ct_select(true, a, b);
    }

    #[test]
    fn test_ct_zero() {
        let mut data = vec![0x42; 32];
        ct_zero(&mut data);
        assert_eq!(data, vec![0x00; 32]);
    }

    #[test]
    fn test_ct_zero_multiple_times() {
        let mut data = vec![0xFF; 16];
        ct_zero(&mut data);
        assert_eq!(data, vec![0x00; 16]);

        // Zeroing already-zero data should be safe
        ct_zero(&mut data);
        assert_eq!(data, vec![0x00; 16]);
    }
}
