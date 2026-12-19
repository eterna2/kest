#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let _ = kest_kernel::canonicalize_jcs(input);
        let bundle = serde_json::from_str::<kest_kernel::TrustBundle>(input).unwrap_or(
            kest_kernel::TrustBundle {
                schema_version: "2.0".to_string(),
                bundle_id: "fuzz".to_string(),
                manifest_signers: vec![],
                policy_signers: vec![],
                approval_signers: vec![],
                ledger_verifiers: vec![],
            },
        );
        let _ = kest_kernel::verify_manifest_only(&bundle, input, 1_800_000_000);
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(input) {
            let _ = kest_kernel::compile_quarantine_schema(&val);
        }
    }
});
