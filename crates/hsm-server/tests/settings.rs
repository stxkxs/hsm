//! The settings of the server, as its program reads them.

use std::process::Command;

/// A server that is told to work in FIPS mode must not start without it.
#[test]
fn the_server_does_not_start_with_a_setting_that_it_cannot_apply() {
    let output = Command::new(env!("CARGO_BIN_EXE_hsm-server"))
        .env_clear()
        .env("HSM_FIPS_MODE", "true")
        .output()
        .expect("the server should start and stop");

    assert!(!output.status.success());
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("HSM_FIPS_MODE"), "{message}");
}
