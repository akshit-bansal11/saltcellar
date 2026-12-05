#![no_main]

use libfuzzer_sys::fuzz_target;

// A 1.x backup chosen for import is untrusted input until it decrypts.
fuzz_target!(|data: &[u8]| {
    let _ = saltcellar_core::testing::parse_legacy(data);
});
