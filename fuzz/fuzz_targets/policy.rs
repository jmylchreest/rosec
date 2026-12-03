#![no_main]

//! Fuzz the WASM provider policy sidecar: TOML parsing, template resolution,
//! and the filesystem/network permissions a policy resolves to.
//!
//! The policy is an untrusted plugin author's claim that the daemon turns into
//! Landlock path rules and a host allow-list, so both the parser and the
//! resolver are exercised here.

use std::collections::HashMap;

use libfuzzer_sys::fuzz_target;
use rosec_wasm::policy::{PluginPolicy, effective_allowed_hosts};

/// Policy files are small; a larger input only slows the fuzzer without adding
/// parser states.
const MAX_INPUT_BYTES: usize = 1_048_576;

fuzz_target!(|input: &[u8]| {
    if input.len() > MAX_INPUT_BYTES {
        return;
    }

    let Ok(policy) = PluginPolicy::from_toml_bytes(input) else {
        return;
    };

    // No user options: exercises missing-required rejection and the skip path
    // for optional file entries.
    let empty = HashMap::new();
    let _ = policy.resolve(&empty);

    // Every declared option supplied: templates expand, and the resolved
    // preopen / allowed-file permission sets are built.
    let mut options: HashMap<String, serde_json::Value> = policy
        .options
        .required
        .iter()
        .chain(policy.options.optional.iter())
        .map(|key| (key.clone(), serde_json::Value::String("/fuzz".to_string())))
        .collect();
    let _ = policy.apply_defaults(&mut options);
    if let Ok(resolved) = policy.resolve(&options) {
        std::hint::black_box(&resolved);
    }

    // Network permissions: the policy baseline extended by one additional
    // host, then replaced wholesale by the policy's own host list.
    let additional = ["fuzz.invalid".to_string()];
    std::hint::black_box(effective_allowed_hosts(
        &policy,
        None,
        &additional,
        &options,
    ));
    std::hint::black_box(effective_allowed_hosts(
        &policy,
        Some(&policy.network.allowed_hosts),
        &[],
        &options,
    ));
});
