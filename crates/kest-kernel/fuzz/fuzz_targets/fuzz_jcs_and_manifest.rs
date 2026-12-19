#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let _ = kest_kernel::canonicalize_jcs(input);
        let _ = kest_kernel::verify_manifest_only(input, input, 1_800_000_000);
    }
});
