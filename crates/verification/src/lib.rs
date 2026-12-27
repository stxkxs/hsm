#![deny(unsafe_code)]
//! Small formulas about signature schemes and secret sharing, checked with the
//! Z3 solver.
//!
//! No check runs or models the HSM's own code, and no other crate depends on
//! this one. A passing check says nothing about the HSM's keys, signatures or
//! secret shares.
//!
//! A check asks Z3 one of two questions:
//!
//! - Does the formula hold for every value?
//!   [`BoundedChecker::verify_property_forall`] asks this, and only
//!   [`Ed25519Verifier::verify_scalar_mult_properties`] uses it.
//! - Does at least one value satisfy the formula?
//!   [`BoundedChecker::verify_property`] asks this, and so does every other
//!   check. Here [`VerificationResult::Verified`] means that such a value
//!   exists, not that the property is proven.
//!
//! The crate's `README.md` lists each check with its formula.
//!
//! # Example
//!
//! ```rust
//! use hsm_verification::ed25519::verify_ed25519_correctness;
//!
//! // Runs the four Ed25519 checks
//! let result = verify_ed25519_correctness();
//! assert!(result.is_ok());
//! ```
//!
//! [`BoundedChecker::verify_property_forall`]: bounded_check::BoundedChecker::verify_property_forall
//! [`BoundedChecker::verify_property`]: bounded_check::BoundedChecker::verify_property
//! [`Ed25519Verifier::verify_scalar_mult_properties`]: ed25519::Ed25519Verifier::verify_scalar_mult_properties
//! [`VerificationResult::Verified`]: bounded_check::VerificationResult::Verified

pub mod bounded_check;
pub mod ecdsa;
pub mod ed25519;
pub mod error;
pub mod rsa;
pub mod shamir;
pub mod smt_encoder;

pub use error::{Result, VerificationError};

use z3::Config;

/// Solver configuration applied to a scoped Z3 context.
///
/// Z3 terms and solvers are built in the calling thread's implicit context.
/// [`VerificationContext::run`] swaps in a context built from this
/// configuration for the duration of a closure.
pub struct VerificationContext {
    config: Config,
}

impl VerificationContext {
    /// Create a new verification context
    pub fn new() -> Self {
        let mut cfg = Config::new();
        cfg.set_timeout_msec(60000); // 60 second timeout
        cfg.set_model_generation(true);
        Self { config: cfg }
    }

    /// Run `f` with every Z3 call inside it bound to a fresh context built
    /// from this configuration.
    ///
    /// Z3 objects created inside `f` belong to that context and cannot be
    /// returned from it, which the `Send + Sync` bounds enforce.
    pub fn run<R: Send + Sync>(&self, f: impl FnOnce() -> R + Send + Sync) -> R {
        z3::with_z3_config(&self.config, f)
    }

    /// Set solver timeout in milliseconds
    pub fn set_timeout(&mut self, timeout_ms: u64) {
        self.config.set_timeout_msec(timeout_ms);
    }
}

impl Default for VerificationContext {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verification_context_creation() {
        let ctx = VerificationContext::new();
        // An empty assertion set is satisfiable in the configured context.
        // Full Z3 integration tests are in the integration test suite
        let result = ctx.run(|| z3::Solver::new().check());
        assert_eq!(result, z3::SatResult::Sat);
    }
}
