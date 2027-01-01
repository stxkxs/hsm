#![no_main]

use libfuzzer_sys::fuzz_target;
use hsm_auth::mtls::cert_validator::CertificateValidator;
use hsm_auth::ClientCertificate;

fuzz_target!(|data: &[u8]| {
    // Test certificate parsing functions with arbitrary data
    // These should never panic, only return errors for invalid input

    // Test DER certificate parsing functions
    let _ = ClientCertificate::from_der(data);
    let _ = CertificateValidator::get_serial_number(data);
});
