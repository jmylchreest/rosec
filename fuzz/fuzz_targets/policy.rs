#![no_main]

//! Fuzz the WASM provider policy sidecar: TOML parsing, template resolution,
//! and the filesystem/network permissions a policy resolves to.
//!
//! The policy is an untrusted plugin author's claim that the daemon turns into
//! Landlock path rules and a host allow-list, so both the parser and the
//! resolver are exercised here.

use std::collections::HashMap;

use libfuzzer_sys::fuzz_target;
use rosec_wasm::policy::{PluginPolicy, URL_HOST_OPTIONS, effective_allowed_hosts};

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

    // The first pass leaves optional values unset. The second supplies overrides.
    let additional = ["fuzz.invalid".to_string()];
    for optional_keys in [&[][..], policy.options.optional.as_slice()] {
        let mut options: HashMap<_, _> = policy
            .options
            .required
            .iter()
            .chain(optional_keys)
            .map(|key| {
                let value = if URL_HOST_OPTIONS.contains(&key.as_str()) {
                    "https://configured.invalid"
                } else {
                    "/fuzz"
                };
                (key.clone(), serde_json::Value::from(value))
            })
            .collect();
        // Only explicitly configured URLs contribute hosts to the daemon’s allow-list.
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

        if policy.apply_defaults(&mut options).is_ok()
            && let Ok(resolved) = policy.resolve(&options)
        {
            std::hint::black_box(&resolved);
        }
    }
});
