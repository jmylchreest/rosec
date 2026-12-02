//! Per-WASM-provider sandbox primitives.
//!
//! Provides:
//!   - [`worker::Worker`] — generic actor pattern for embedding a sync,
//!     stateful resource (extism::Plugin) inside an async daemon.
//!     Eliminates the async-blocking anti-pattern of calling the sync
//!     `Plugin::call` under a `tokio::sync::Mutex` from async code.
//!   - [`policy_to_ruleset`] — pure function translating `PluginPolicy` +
//!     resolved options into the `PathRule`/`ConnectPort` lists that
//!     `rosec_core::sandbox::landlock` consumes. Per-provider Landlock
//!     applied at worker thread startup.

pub(crate) mod policy_to_ruleset;
pub(crate) mod wasm_worker;
pub(crate) mod worker;

pub(crate) fn plugin_builder(manifest: &extism::Manifest) -> extism::PluginBuilder<'_> {
    // Under MCL_FUTURE even unused virtual reservations count against RLIMIT_MEMLOCK.
    let mut config = wasmtime::Config::new();
    config
        .memory_reservation(8 << 20)
        .memory_reservation_for_growth(8 << 20)
        .memory_guard_size(64 << 10);
    extism::PluginBuilder::new(manifest).with_wasmtime_config(config)
}
