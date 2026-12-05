#![no_main]

use libfuzzer_sys::fuzz_target;

// The vault parser and the recovery-key parser take untrusted input: a file
// someone may have edited, and text a person types.
fuzz_target!(|data: &[u8]| {
    let _ = saltcellar_core::testing::parse_vault(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = saltcellar_core::testing::parse_recovery(text);
    }
});
