//! Specialised actor for owning an extism `Plugin` on a dedicated thread.
//!
//! Differs from the generic `Worker<R>` in two ways: it multiplexes
//! filesystem watch events alongside async caller requests on the same
//! thread (avoiding a separate dispatcher with its own Plugin lock), and
//! it handles wasmtime trap recovery transparently — the caller sees the
//! ordinary `Err` from the failed call but the next request lands on a
//! freshly-rebuilt Plugin instance.
//!
//! This is also the natural site to apply per-provider Landlock: the
//! `restrict_self()` syscall affects only the calling thread, so applying
//! it once at worker-thread start gives a kernel-enforced sandbox around
//! every guest call without disturbing the rest of the daemon.

use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::thread;
use std::time::Duration;

use anyhow::anyhow;
use crossbeam_channel as cb;
use extism::{Manifest, Plugin, Wasm};
use rosec_core::{ProviderCallbacks, ProviderError};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::oneshot;
use tracing::{debug, error, info, warn};

use crate::host_watch::WatchEvent;
use crate::protocol::{LockResponse, ReadinessProbe, ResumeSession, SimpleResponse, UnlockRequest};
use crate::provider::{
    CallOutcome, GUEST_CALL_TIMEOUT, call_guest_json, call_guest_json_no_input,
    call_guest_json_sensitive, init_guest, query_attribute_descriptors, query_auth_fields,
    query_capabilities, query_readiness_probes, query_registration_info,
};

// The guest and HTTP execution deadline expires before the caller deadline.
const HOST_CALL_TIMEOUT: Duration = Duration::from_secs(185);

#[derive(Default)]
struct Control {
    watch_callbacks: Weak<RwLock<ProviderCallbacks>>,
    generation: u64,
    closing: bool,
    preserve_for_lock: bool,
    // A successful lock can hand off a session across guest recreation.
    resume_session: Option<ResumeSession>,
    next_id: u64,
    active: Option<(u64, extism::CancelHandle)>,
}

// A cancelled future must invalidate the instance even if its reply was already
// queued. The worker checks generation again before servicing any later call.
struct CallGuard {
    control: Arc<Mutex<Control>>,
    id: u64,
    armed: bool,
    wake: cb::Sender<()>,
}
impl Drop for CallGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut c = self.control.lock().unwrap_or_else(|e| e.into_inner());
            c.generation = c.generation.wrapping_add(1);
            c.preserve_for_lock = false;
            let _ = self.wake.try_send(());
            if let Some((id, handle)) = &c.active
                && *id == self.id
            {
                let _ = handle.cancel();
            }
        }
    }
}

/// Capacity of the call-request channel between async callers and the
/// worker thread. Per-provider activity is sequential (one user, one
/// vault) so 16 in-flight is plenty; the bound prevents a misbehaving
/// caller from queueing unbounded work.
const CALL_CHANNEL_CAPACITY: usize = 16;

/// Quiet window inside which contiguous watch events for the same path
/// collapse into a single `on_path_changed` dispatch. A typical editor save
/// fires 3-5 inotify events within tens of ms; we want one guest call.
const WATCH_DEBOUNCE: Duration = Duration::from_millis(500);

/// A boxed unit of work the worker executes against `&mut Plugin`.
/// The `&mut bool` is the closure's signal back to the worker that the
/// Plugin needs recreation after this call (set when a wasmtime trap
/// corrupts the instance). The worker rebuilds the Plugin between
/// requests; subsequent calls land on a fresh instance.
type CallFn = Box<dyn FnOnce(&mut Plugin, &mut bool) + Send + 'static>;

/// One-time outputs the worker emits after init: the eagerly-queried
/// guest metadata plus a flag indicating whether `on_path_changed` is
/// available. The async caller (WasmProvider::new) waits for these on
/// the init oneshot before returning to its caller.
pub(crate) struct WasmInitOutputs {
    pub user_facing_errors: bool,
    pub supports_cache_abi: bool,
    pub supports_unlock_credential_abi: bool,
    pub capabilities: Vec<rosec_core::Capability>,
    pub attribute_descriptors: &'static [rosec_core::AttributeDescriptor],
    pub auth_fields: &'static [rosec_core::AuthField],
    pub registration_info: Option<rosec_core::RegistrationInfo>,
    pub readiness_probes: Vec<ReadinessProbe>,
}

pub(crate) struct WasmWorker {
    tx: cb::Sender<CallFn>,
    label: String,
    call_timeout: Duration,
    control: Arc<Mutex<Control>>,
    wake: cb::Sender<()>,
    /// Held so callers can identify the thread in panics / debuggers.
    /// Not joined on Drop because pending guest calls (e.g. an in-flight
    /// 60-second Argon2 unlock) could pin shutdown.
    _handle: thread::JoinHandle<()>,
}

impl Drop for WasmWorker {
    fn drop(&mut self) {
        let mut control = self.control.lock().unwrap_or_else(|e| e.into_inner());
        control.closing = true;
        self.invalidate_locked(&mut control);
    }
}

impl WasmWorker {
    pub(crate) fn observe_watch_locks(&self, callbacks: &Arc<RwLock<ProviderCallbacks>>) {
        self.control
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .watch_callbacks = Arc::downgrade(callbacks);
    }

    /// Spawn a dedicated worker thread, build the Plugin under its
    /// Landlock domain (when enabled), eagerly query metadata, and return
    /// the worker handle alongside those metadata outputs.
    ///
    /// Blocks until the worker reports init completion (success or failure)
    /// via an internal oneshot — the caller (WasmProvider::new) is therefore
    /// guaranteed that any subsequent `call()` lands on a live Plugin.
    pub(crate) fn spawn(
        config: crate::WasmProviderConfig,
    ) -> Result<(Self, WasmInitOutputs), ProviderError> {
        let (call_tx, call_rx) = cb::bounded::<CallFn>(CALL_CHANNEL_CAPACITY);
        let (init_tx, init_rx) =
            std::sync::mpsc::sync_channel::<Result<WasmInitOutputs, String>>(0);
        let label = format!("wasm-{}", config.id);
        let label_for_thread = label.clone();
        let call_timeout = if config.kind == "protonpass" {
            Duration::from_secs(65)
        } else {
            HOST_CALL_TIMEOUT
        };
        let config_for_thread = config.clone();
        let control = Arc::new(Mutex::new(Control::default()));
        let thread_control = Arc::clone(&control);
        let (wake, wake_rx) = cb::bounded(1);

        let handle = thread::Builder::new()
            .name(label.clone())
            .spawn(move || {
                worker_thread_main(
                    config_for_thread,
                    call_rx,
                    init_tx,
                    label_for_thread,
                    thread_control,
                    wake_rx,
                )
            })
            .map_err(|e| {
                ProviderError::Other(anyhow!("failed to spawn wasm worker thread: {e}"))
            })?;

        match init_rx.recv() {
            Ok(Ok(outputs)) => Ok((
                Self {
                    tx: call_tx,
                    label,
                    call_timeout,
                    control,
                    wake,
                    _handle: handle,
                },
                outputs,
            )),
            Ok(Err(msg)) => Err(ProviderError::Other(anyhow!(
                "wasm worker '{label}' init failed: {msg}"
            ))),
            Err(_) => Err(ProviderError::Other(anyhow!(
                "wasm worker '{label}' panicked during init"
            ))),
        }
    }

    /// Dispatch a closure to the worker thread; await its result.
    ///
    /// The closure runs with exclusive `&mut Plugin` on the worker's
    /// dedicated thread, returning a tuple of `(result, CallOutcome)`. The
    /// outcome tells the worker whether a wasmtime trap occurred — on
    /// `PluginCallFailed` the worker rebuilds the Plugin between requests
    /// so subsequent calls land on a fresh instance.
    ///
    /// Long-running guest work (Argon2, network calls) no longer pins a
    /// tokio worker — the daemon's runtime stays responsive.
    pub(crate) async fn call<T, F>(&self, f: F) -> Result<T, ProviderError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Plugin) -> (Result<T, ProviderError>, CallOutcome) + Send + 'static,
    {
        self.call_with_timeout(self.call_timeout, f).await
    }

    async fn call_with_timeout<T, F>(&self, timeout: Duration, f: F) -> Result<T, ProviderError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Plugin) -> (Result<T, ProviderError>, CallOutcome) + Send + 'static,
    {
        self.call_in_generation(None, timeout, f).await?
    }

    pub(crate) fn generation(&self) -> u64 {
        self.control
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation
    }

    pub(crate) fn check_generation(&self, generation: u64) -> Result<(), ProviderError> {
        if self.generation() == generation {
            Ok(())
        } else {
            Err(ProviderError::Locked)
        }
    }

    pub(crate) fn commit_for_generation<T>(
        &self,
        generation: u64,
        f: impl FnOnce() -> Result<T, ProviderError>,
    ) -> Result<T, ProviderError> {
        let control = self.control.lock().unwrap_or_else(|e| e.into_inner());
        if control.generation != generation {
            return Err(ProviderError::Locked);
        }
        f()
    }

    pub(crate) async fn call_for_generation<T, F>(
        &self,
        generation: u64,
        f: F,
    ) -> Result<T, ProviderError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Plugin) -> (Result<T, ProviderError>, CallOutcome) + Send + 'static,
    {
        self.dispatch_for_generation(generation, f).await?
    }

    /// The outer error confirms the guest call never started.
    pub(crate) async fn dispatch_for_generation<T, F>(
        &self,
        generation: u64,
        f: F,
    ) -> Result<Result<T, ProviderError>, ProviderError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Plugin) -> (Result<T, ProviderError>, CallOutcome) + Send + 'static,
    {
        self.call_in_generation(Some(generation), self.call_timeout, f)
            .await
    }

    async fn call_in_generation<T, F>(
        &self,
        expected: Option<u64>,
        timeout: Duration,
        f: F,
    ) -> Result<Result<T, ProviderError>, ProviderError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Plugin) -> (Result<T, ProviderError>, CallOutcome) + Send + 'static,
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        let (id, generation) = {
            let mut c = self.control.lock().unwrap_or_else(|e| e.into_inner());
            if expected.is_some_and(|generation| generation != c.generation) {
                return Err(ProviderError::Locked);
            }
            c.next_id = c.next_id.wrapping_add(1);
            (c.next_id, c.generation)
        };
        let control = Arc::clone(&self.control);
        let mut guard = CallGuard {
            control: Arc::clone(&control),
            id,
            armed: false,
            wake: self.wake.clone(),
        };
        self.tx
            .try_send(Box::new(move |plugin, needs_recreate| {
                {
                    let mut c = control.lock().unwrap_or_else(|e| e.into_inner());
                    if reply_tx.is_closed() || generation != c.generation {
                        let _ = reply_tx.send(Err(ProviderError::Locked));
                        return;
                    }
                    c.active = Some((id, plugin.cancel_handle()));
                }
                let (mut result, outcome) = f(plugin);
                let mut c = control.lock().unwrap_or_else(|e| e.into_inner());
                c.active = None;
                if generation != c.generation || reply_tx.is_closed() {
                    *needs_recreate = true;
                    result = Err(ProviderError::Locked);
                }
                if outcome == CallOutcome::PluginCallFailed {
                    *needs_recreate = true;
                }
                let _ = reply_tx.send(Ok(result));
            }))
            .map_err(|e| {
                ProviderError::Unavailable(match e {
                    cb::TrySendError::Full(_) => format!("wasm worker '{}' is busy", self.label),
                    cb::TrySendError::Disconnected(_) => {
                        format!("wasm worker '{}' has stopped", self.label)
                    }
                })
            })?;
        guard.armed = true;
        match tokio::time::timeout(timeout, reply_rx).await {
            Ok(Ok(result)) => {
                guard.armed = false;
                result
            }
            Ok(Err(_)) => Ok(Err(ProviderError::Unavailable(format!(
                "wasm worker '{}' dropped reply",
                self.label
            )))),
            Err(_) => Ok(Err(ProviderError::Unavailable(format!(
                "wasm worker '{}' did not reply within {}s",
                self.label,
                timeout.as_secs()
            )))),
        }
    }

    /// Invalidate queued calls and cancel active execution before locking. Even
    /// if the queue is full, the next request must use a fresh locked instance.
    pub(crate) fn invalidate(&self) {
        let mut c = self.control.lock().unwrap_or_else(|e| e.into_inner());
        self.invalidate_locked(&mut c);
    }

    pub(crate) fn invalidate_for_remote_logout(&self, fence: impl FnOnce(u64)) -> u64 {
        let mut c = self.control.lock().unwrap_or_else(|e| e.into_inner());
        c.resume_session = None;
        self.invalidate_locked(&mut c);
        fence(c.generation);
        c.generation
    }

    fn invalidate_locked(&self, c: &mut Control) {
        c.generation = c.generation.wrapping_add(1);
        c.preserve_for_lock = false;
        let _ = self.wake.try_send(());
        if let Some((_, handle)) = &c.active {
            let _ = handle.cancel();
        }
    }

    /// Fence queued operations, let an idle guest clean up its session, then
    /// discard the instance regardless of cleanup success. Active execution is
    /// cancelled and discarded first; remote cleanup is best effort in that case.
    pub(crate) async fn lock(&self) -> Result<SimpleResponse, ProviderError> {
        struct LockGuard<'a>(&'a WasmWorker);
        impl Drop for LockGuard<'_> {
            fn drop(&mut self) {
                self.0.invalidate();
            }
        }
        let _guard = LockGuard(self);
        let generation = {
            let mut c = self.control.lock().unwrap_or_else(|e| e.into_inner());
            c.generation = c.generation.wrapping_add(1);
            c.preserve_for_lock = c.active.is_none();
            if let Some((_, handle)) = &c.active {
                let _ = handle.cancel();
            }
            let _ = self.wake.try_send(());
            c.generation
        };
        let control = Arc::clone(&self.control);
        self.call_for_generation(generation, move |plugin| {
            let (result, _) = call_guest_json_no_input::<LockResponse>(plugin, "lock");
            let result = result.map(|response| {
                let mut c = control.lock().unwrap_or_else(|e| e.into_inner());
                if c.generation == generation
                    && response.result.ok
                    && let Some(session) = response.resume_session
                {
                    c.resume_session = Some(session);
                }
                response.result
            });
            (result, CallOutcome::PluginCallFailed)
        })
        .await
    }

    pub(crate) async fn dispatch_unlock(
        &self,
        generation: u64,
        mut request: UnlockRequest,
        resume: bool,
    ) -> Result<Result<SimpleResponse, ProviderError>, ProviderError> {
        let control = Arc::clone(&self.control);
        self.dispatch_for_generation(generation, move |plugin| {
            {
                let mut c = control.lock().unwrap_or_else(|e| e.into_inner());
                if c.generation != generation {
                    return (Err(ProviderError::Locked), CallOutcome::Clean);
                }
                // Refresh may rotate the credential, so submit it at most once.
                let session = c.resume_session.take();
                if resume && request.registration_fields.is_none() && request.auth_fields.is_none()
                {
                    request.resume_session = session;
                }
            }
            call_guest_json_sensitive(plugin, "unlock", &request)
        })
        .await
    }

    /// Convenience wrapper around [`Self::call`] for the canonical pattern:
    /// serialize JSON input, dispatch via `plugin.call`, deserialize JSON
    /// output. Used by most Provider trait methods.
    pub(crate) async fn call_json<I, O>(
        &self,
        func: &'static str,
        input: I,
    ) -> Result<O, ProviderError>
    where
        I: Serialize + Send + 'static,
        O: DeserializeOwned + Send + 'static,
    {
        self.call(move |plugin| call_guest_json::<I, O>(plugin, func, &input))
            .await
    }

    /// Convenience for guest calls that take no JSON input.
    pub(crate) async fn call_json_no_input<O>(&self, func: &'static str) -> Result<O, ProviderError>
    where
        O: DeserializeOwned + Send + 'static,
    {
        self.call(move |plugin| call_guest_json_no_input::<O>(plugin, func))
            .await
    }
}

/// Compiled code and callback bindings belong exclusively to one worker.
struct CompiledGuest {
    compiled: extism::CompiledPlugin,
    bindings: crate::host_state::HostBindings,
    files: crate::host_file::FileState,
}

fn compile_guest(
    config: &crate::WasmProviderConfig,
    files: crate::host_file::FileState,
) -> Result<CompiledGuest, ProviderError> {
    let wasm = Wasm::data((*config.wasm_bytes).clone());
    let mut manifest = Manifest::new([wasm])
        .with_allowed_hosts(config.allowed_hosts.iter().cloned())
        .with_timeout(GUEST_CALL_TIMEOUT)
        .with_memory_max(config.wasm_memory_limit_mib.pages());
    if config.kind == "protonpass" {
        manifest = manifest.with_timeout(Duration::from_secs(60));
        manifest.memory.max_http_response_bytes = Some(8 * 1024 * 1024);
    }
    for (src, dest) in &config.allowed_paths {
        manifest = manifest.with_allowed_path(src.clone(), dest);
    }

    let bindings = crate::host_state::HostBindings::unbound();
    let mut host_fns = crate::host_http::bind_http_host_functions(&bindings);
    host_fns.extend(crate::host_file::bind_file_host_functions(&bindings));
    host_fns.extend(crate::host_watch::bind_watch_host_functions(&bindings));

    let compiled = super::plugin_builder(&manifest)
        .with_functions(host_fns)
        .with_wasi(true)
        .compile()
        .map_err(|e| {
            ProviderError::Other(anyhow!(
                "failed to compile WASM plugin '{}': {e}",
                config.wasm_path
            ))
        })?;
    Ok(CompiledGuest {
        compiled,
        bindings,
        files,
    })
}

impl CompiledGuest {
    fn instantiate(
        &self,
        config: &crate::WasmProviderConfig,
    ) -> Result<(Plugin, cb::Receiver<WatchEvent>), ProviderError> {
        // Assign the complete set of resources before any guest code can run.
        let events = self
            .bindings
            .reset(&config.tls_mode, &self.files)
            .map_err(ProviderError::Other)?;
        let plugin = Plugin::new_from_compiled(&self.compiled)
            .map_err(|e| ProviderError::Other(anyhow!("failed to instantiate WASM plugin: {e}")))?;
        Ok((plugin, events))
    }
}

/// Body of the worker thread. Owns the Plugin from construction through
/// shutdown; never returns it to another thread.
fn worker_thread_main(
    config: crate::WasmProviderConfig,
    call_rx: cb::Receiver<CallFn>,
    init_tx: std::sync::mpsc::SyncSender<Result<WasmInitOutputs, String>>,
    label: String,
    control: Arc<Mutex<Control>>,
    wake_rx: cb::Receiver<()>,
) {
    let _span = tracing::error_span!(
        "wasm_provider",
        provider = %config.id,
        wasm_memory_limit_mib = config.wasm_memory_limit_mib.mib(),
    )
    .entered();
    tracing::debug!("configured guest linear-memory budget");

    let mut files = crate::host_file::new_file_state(&config.allowed_files);
    #[cfg(target_os = "linux")]
    if let Err(error) = files.prepare_opener() {
        let _ = init_tx.send(Err(format!("prepare file access: {error}")));
        return;
    }

    // 1. Apply per-provider Landlock under BestEffort. Failure logs but
    // does not abort init — Landlock is defence-in-depth, not the primary
    // gate (wasmtime sandboxing + userspace policy enforcement remain).
    if let Err(e) = apply_landlock(&config) {
        warn!(provider = %config.id, error = %e, "wasm worker: Landlock apply failed (continuing)");
    }

    // 2. Build the Plugin and run guest init.
    let guest = match compile_guest(&config, files) {
        Ok(p) => p,
        Err(e) => {
            let _ = init_tx.send(Err(format!("plugin build: {e}")));
            return;
        }
    };
    let (mut plugin, watch_rx) = match guest.instantiate(&config) {
        Ok(plugin) => plugin,
        Err(e) => {
            let _ = init_tx.send(Err(e.to_string()));
            return;
        }
    };
    let init = match init_guest(&mut plugin, &config, "init") {
        Ok(response) => response,
        Err(error) => {
            let _ = init_tx.send(Err(format!("init: {error}")));
            return;
        }
    };

    // 3. Eager metadata queries — once at startup, results outlive the
    // Plugin via Box::leak in the query helpers.
    let outputs = WasmInitOutputs {
        user_facing_errors: init.user_facing_errors,
        supports_cache_abi: plugin.function_exists("export_cache")
            && plugin.function_exists("restore_cache"),
        supports_unlock_credential_abi: plugin.function_exists("export_unlock_credential_v1")
            && plugin.function_exists("unlock_with_credential_v1"),
        capabilities: query_capabilities(&mut plugin, &config.id),
        attribute_descriptors: query_attribute_descriptors(&mut plugin, &config.id),
        auth_fields: query_auth_fields(&mut plugin, &config.id),
        registration_info: query_registration_info(&mut plugin, &config.id),
        readiness_probes: query_readiness_probes(&mut plugin, &config.id),
    };

    debug!(
        provider = %config.id,
        caps = ?outputs.capabilities,
        attrs = outputs.attribute_descriptors.len(),
        auth = outputs.auth_fields.len(),
        reg = outputs.registration_info.is_some(),
        probes = outputs.readiness_probes.len(),
        "WASM provider initialised on worker thread",
    );
    let _ = init_tx.send(Ok(outputs));
    drop(init_tx);

    // 4. Service requests until the call channel closes (Drop of WasmWorker).
    main_loop(
        (plugin, watch_rx),
        &guest,
        &call_rx,
        &config,
        &label,
        &control,
        &wake_rx,
    );
}

/// Resolve the directory wasmtime uses for its module cache. Mirrors
/// wasmtime's own logic: `$XDG_CACHE_HOME/wasmtime` if set, else
/// `$HOME/.cache/wasmtime`. Returns `None` when neither is available
/// (e.g. very stripped systemd unit) — the worker proceeds without
/// granting the path, accepting the recompile-each-time cost.
fn wasmtime_cache_dir() -> Option<std::path::PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|s| !s.is_empty()) {
        return Some(std::path::PathBuf::from(xdg).join("wasmtime"));
    }
    let home = std::env::var_os("HOME").filter(|s| !s.is_empty())?;
    Some(std::path::PathBuf::from(home).join(".cache/wasmtime"))
}

/// Apply the per-provider Landlock ruleset to the calling thread.
fn apply_landlock(config: &crate::WasmProviderConfig) -> Result<(), anyhow::Error> {
    // The translator needs PluginPolicy + ResolvedPolicy. The daemon
    // already resolved both before constructing the WasmProviderConfig
    // and stashed them inside; for now we'll compute a minimal ruleset
    // from the config's allowed_hosts/allowed_paths/allowed_files since
    // the WasmProviderConfig is the single source of truth here.
    use rosec_core::sandbox::landlock::{FsMode, PathRule};
    use std::path::PathBuf;

    let mut paths: Vec<PathRule> = Vec::new();
    // Base provider needs: libs / certs / DNS / proc-self.
    for p in [
        "/usr/lib",
        "/lib",
        "/usr/lib64",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ld.so.preload",
        "/etc/ssl",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
        "/etc/hosts",
        "/proc/self",
        "/sys/devices/system/cpu",
    ] {
        paths.push(PathRule::ro(p));
    }

    for (src, _) in &config.allowed_paths {
        let raw = src.strip_prefix("ro:").unwrap_or(src.as_str());
        paths.push(PathRule {
            path: PathBuf::from(raw),
            mode: if src.starts_with("ro:") {
                FsMode::Ro
            } else {
                FsMode::Rw
            },
        });
    }
    for f in &config.allowed_files {
        paths.push(PathRule::ro(f.clone()));
    }

    // wasmtime's module cache lives under $XDG_CACHE_HOME (or ~/.cache).
    // JIT compilation persists artefacts there; without RW access wasmtime
    // logs a warning and recompiles on every load. Best-effort: skip if
    // neither variable resolves to a path we can use.
    if let Some(cache_dir) = wasmtime_cache_dir() {
        paths.push(PathRule {
            path: cache_dir,
            mode: FsMode::Rw,
        });
    }

    let ports = super::policy_to_ruleset::ports_for_hosts(&config.allowed_hosts);

    rosec_core::sandbox::landlock::apply_paths_and_ports(&paths, &ports)
        .map_err(|e| anyhow!("{e}"))?;
    Ok(())
}

/// Multiplex caller requests and watch events on the same thread.
///
/// `select!` blocks until either channel has data. Watch events get
/// debounced and dispatched via `on_path_changed` to the same Plugin
/// the caller closures see — no cross-thread synchronisation needed.
fn main_loop(
    (mut plugin, mut watch_rx): (Plugin, cb::Receiver<WatchEvent>),
    guest: &CompiledGuest,
    call_rx: &cb::Receiver<CallFn>,
    config: &crate::WasmProviderConfig,
    label: &str,
    control: &Mutex<Control>,
    wake_rx: &cb::Receiver<()>,
) {
    let mut generation = 0;
    loop {
        // Two-step: select! borrows the receivers, the match arm has owned
        // access. Action carries the work out so we can mutate plugin /
        // watch_rx freely below.
        enum Action {
            Call(CallFn),
            Watch(WatchEvent),
            CallClosed,
            WatchClosed,
            Invalidate,
        }
        let action = cb::select_biased! {
            recv(wake_rx) -> msg => if msg.is_ok() { Action::Invalidate } else { Action::CallClosed },
            recv(call_rx) -> msg => match msg {
                Ok(c) => Action::Call(c),
                Err(_) => Action::CallClosed,
            },
            recv(&watch_rx) -> msg => match msg {
                Ok(e) => Action::Watch(e),
                Err(_) => Action::WatchClosed,
            },
        };

        let (current, preserve) = {
            let mut c = control.lock().unwrap_or_else(|e| e.into_inner());
            if c.closing {
                return;
            }
            let preserve = c.preserve_for_lock;
            c.preserve_for_lock = false;
            (c.generation, preserve)
        };
        if current != generation {
            if !preserve
                && recreate_in_place(&mut plugin, &mut watch_rx, guest, config, label).is_err()
            {
                return;
            }
            generation = current;
            if !preserve && matches!(action, Action::Watch(_)) {
                continue;
            }
        }
        match action {
            Action::Invalidate => {}
            Action::Call(call) => {
                let mut needs_recreate = false;
                run_call(&mut plugin, call, &mut needs_recreate, label);
                if needs_recreate
                    && !control.lock().unwrap_or_else(|e| e.into_inner()).closing
                    && recreate_in_place(&mut plugin, &mut watch_rx, guest, config, label).is_err()
                {
                    return;
                }
            }
            Action::Watch(first) => {
                let failed =
                    process_watch_burst(&mut plugin, first, &watch_rx, &config.id).is_err();
                let callbacks = control
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .watch_callbacks
                    .upgrade();
                // A live guest can handle a failed reload by locking itself and
                // returning success. No explicit sync runs to publish that lock.
                let mut discard = failed;
                if let Some(callbacks) = callbacks {
                    let unlocked = !failed
                        && call_guest_json_no_input::<crate::protocol::StatusResponse>(
                            &mut plugin,
                            "status",
                        )
                        .0
                        .is_ok_and(|status| !status.locked);
                    if unlocked {
                        // Invalidate consumer inventories, including the SSH
                        // key store, as soon as the new database is visible.
                        let current = {
                            let c = control.lock().unwrap_or_else(|e| e.into_inner());
                            !c.closing && c.generation == generation
                        };
                        let notify = callbacks
                            .read()
                            .ok()
                            .and_then(|cb| cb.on_sync_succeeded.clone());
                        if current && let Some(notify) = notify {
                            notify(true);
                        }
                        continue;
                    }
                    discard = true;
                    {
                        let mut c = control.lock().unwrap_or_else(|e| e.into_inner());
                        if c.closing {
                            return;
                        }
                        // Fence pending grants and calls from the lost session.
                        if c.generation == generation {
                            generation = generation.wrapping_add(1);
                            c.generation = generation;
                        }
                    }
                    let on_locked = callbacks.read().ok().and_then(|cb| cb.on_locked.clone());
                    if let Some(notify) = on_locked {
                        notify();
                    }
                }
                if discard
                    && recreate_in_place(&mut plugin, &mut watch_rx, guest, config, label).is_err()
                {
                    return;
                }
            }
            Action::CallClosed => {
                debug!(worker = %label, "call channel closed, exiting");
                return;
            }
            Action::WatchClosed => {
                // Watch sender dropped — plugin doesn't use watches, or
                // the host fns were rebuilt. Keep serving calls.
                watch_rx = cb::never();
            }
        }
    }
}

/// Run a single dispatched closure under `catch_unwind` so a panicking
/// call does not take the worker thread down. The closure signals trap
/// detection by setting `*needs_recreate = true`.
fn run_call(plugin: &mut Plugin, call: CallFn, needs_recreate: &mut bool, label: &str) {
    if std::panic::catch_unwind(AssertUnwindSafe(|| call(plugin, needs_recreate))).is_err() {
        *needs_recreate = true;
        error!(worker = %label, "wasm worker call panicked; discarding instance");
    }
}

/// Rebuild the Plugin in place after a wasmtime trap. Replaces both the
/// Plugin and the watch receiver (a fresh Plugin owns a fresh watch
/// channel — the old one's sender is dropped when the old host fns drop).
///
/// A failed rebuild stops the worker. Never reuse a damaged instance.
fn recreate_in_place(
    plugin: &mut Plugin,
    watch_rx: &mut cb::Receiver<WatchEvent>,
    guest: &CompiledGuest,
    config: &crate::WasmProviderConfig,
    label: &str,
) -> Result<(), ()> {
    info!(worker = %label, "recreating plugin after invalidation");
    let (mut new_plugin, new_watch_rx) = guest.instantiate(config).map_err(|e| {
        warn!(worker = %label, error = %e, "plugin recreate failed; stopping worker");
    })?;
    init_guest(&mut new_plugin, config, "re-init").map_err(|_| {
        warn!(worker = %label, "plugin re-init failed; stopping worker");
    })?;
    *plugin = new_plugin;
    *watch_rx = new_watch_rx;
    Ok(())
}

/// Drain consecutive watch events for the same paths within a 500ms
/// quiet window, then dispatch one `on_path_changed` per unique path
/// to the guest. Mirrors the old async dispatcher's coalescing.
fn process_watch_burst(
    plugin: &mut Plugin,
    first: WatchEvent,
    watch_rx: &cb::Receiver<WatchEvent>,
    provider_id: &str,
) -> Result<(), ()> {
    use std::collections::HashMap;

    let mut pending: HashMap<String, String> = HashMap::new();
    pending.insert(first.path, first.kind);

    let deadline = std::time::Instant::now() + WATCH_DEBOUNCE;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match watch_rx.recv_timeout(remaining) {
            Ok(evt) => {
                pending.insert(evt.path, evt.kind);
            }
            Err(cb::RecvTimeoutError::Timeout) => break,
            Err(cb::RecvTimeoutError::Disconnected) => break,
        }
    }

    if !plugin.function_exists("on_path_changed") {
        return Ok(());
    }

    for (path, kind) in pending {
        let payload = WatchEvent { path, kind };
        let json = match serde_json::to_vec(&payload) {
            Ok(v) => v,
            Err(e) => {
                warn!(provider = %provider_id, error = %e, "host_watch: serialize failed");
                continue;
            }
        };
        debug!(
            provider = %provider_id,
            path = %payload.path,
            kind = %payload.kind,
            "host_watch: dispatching on_path_changed",
        );
        if plugin
            .call::<&[u8], &[u8]>("on_path_changed", &json)
            .is_err()
        {
            debug!(
                provider = %provider_id,
                path = %payload.path,
                "on_path_changed call failed",
            );
            return Err(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::SimpleResponse;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn config() -> crate::WasmProviderConfig {
        // State lives inside actual WASM memory; recreation must clear it.
        let bytes = br#"(module
            (import "extism:host/env" "alloc" (func $alloc (param i64) (result i64)))
            (import "extism:host/env" "store_u8" (func $store (param i64 i32)))
            (import "extism:host/env" "output_set" (func $output (param i64 i64)))
            (global $secret (mut i32) (i32.const 0))
            (func $reply (param $value i32) (local $p i64)
                i64.const 1 call $alloc local.set $p
                local.get $p local.get $value call $store
                local.get $p i64.const 1 call $output)
            (func (export "init") (result i32) (local $p i64)
                i64.const 11 call $alloc local.set $p
                local.get $p i32.const 123 call $store
                local.get $p i64.const 1 i64.add i32.const 34 call $store
                local.get $p i64.const 2 i64.add i32.const 111 call $store
                local.get $p i64.const 3 i64.add i32.const 107 call $store
                local.get $p i64.const 4 i64.add i32.const 34 call $store
                local.get $p i64.const 5 i64.add i32.const 58 call $store
                local.get $p i64.const 6 i64.add i32.const 116 call $store
                local.get $p i64.const 7 i64.add i32.const 114 call $store
                local.get $p i64.const 8 i64.add i32.const 117 call $store
                local.get $p i64.const 9 i64.add i32.const 101 call $store
                local.get $p i64.const 10 i64.add i32.const 125 call $store
                local.get $p i64.const 11 call $output i32.const 0)
            (func (export "set") (result i32)
                i32.const 1 global.set $secret i32.const 0)
            (func (export "read") (result i32)
                global.get $secret call $reply i32.const 0)
            (func (export "spin") (result i32)
                i32.const 1 global.set $secret (loop $forever br $forever) i32.const 0)
            (func (export "trap") (result i32)
                i32.const 1 global.set $secret unreachable)
        )"#
        .to_vec();
        crate::WasmProviderConfig {
            id: "worker-security-test".into(),
            name: "test".into(),
            kind: "test".into(),
            wasm_path: "synthetic.wat".into(),
            wasm_bytes: Arc::new(bytes),
            allowed_hosts: vec![],
            wasm_memory_limit_mib: Default::default(),
            allowed_paths: vec![],
            allowed_files: vec![],
            options: Default::default(),
            offline_cache: false,
            cache: Default::default(),
            tls_mode: rosec_core::config::TlsMode::Bundled,
            tls_mode_probe: rosec_core::config::TlsMode::Bundled,
            unlock_timeout_secs: 30,
        }
    }
    async fn invoke(worker: &WasmWorker, name: &'static str) -> Result<Vec<u8>, ProviderError> {
        worker
            .call(move |p| match p.call::<(), Vec<u8>>(name, ()) {
                Ok(v) => (Ok(v), CallOutcome::Clean),
                Err(_) => (Err(ProviderError::Locked), CallOutcome::PluginCallFailed),
            })
            .await
    }
    async fn locked(worker: &WasmWorker) {
        assert_eq!(invoke(worker, "read").await.unwrap(), vec![0]);
    }

    fn reply(name: &str, json: &str) -> String {
        let mut wat = format!(
            "(func ${name} (local $p i64) i64.const {} call $alloc local.set $p ",
            json.len()
        );
        for (i, byte) in json.bytes().enumerate() {
            wat.push_str(&format!(
                "local.get $p i64.const {i} i64.add i32.const {byte} call $store "
            ));
        }
        wat.push_str(&format!(
            "local.get $p i64.const {} call $output)",
            json.len()
        ));
        wat
    }

    fn cache_fixture_config(offline: bool) -> crate::WasmProviderConfig {
        let mut cfg = config();
        let mut wat = String::from_utf8((*cfg.wasm_bytes).clone()).unwrap();
        wat.pop();
        wat.push_str(&reply("yes", r#"{"ok":true}"#));
        wat.push_str(&reply("no", r#"{"ok":false,"error":"sync failed"}"#));
        wat.push_str(&reply("blob", r#"{"ok":true,"blob_b64":"dmF1bHQ="}"#));
        wat.push_str(&reply("caps", r#"{"capabilities":["offline_cache"]}"#));
        wat.push_str(&reply("locked", r#"{"locked":true}"#));
        wat.push_str(&reply("unlocked", r#"{"locked":false}"#));
        if offline {
            // This host is outside the empty allowlist. No network I/O occurs.
            wat.push_str(&reply(
                "probes",
                r#"{"probes":[{"kind":"tcp","host":"offline.invalid","port":443}]}"#,
            ));
            wat.push_str(
                r#"(func (export "readiness_probes") (result i32) call $probes i32.const 0)"#,
            );
        }
        wat.push_str(
            r#"
            (func (export "capabilities") (result i32) call $caps i32.const 0)
            (global $open (mut i32) (i32.const 0))
            (func (export "status") (result i32)
                global.get $open if call $unlocked else call $locked end i32.const 0)
            (func (export "unlock") (result i32) call $yes i32.const 0
                i32.const 1 global.set $open)
            (func (export "restore_cache") (result i32)
                i32.const 1 global.set $open call $yes i32.const 0)
            (func (export "export_cache") (result i32) call $blob i32.const 0)
            (func (export "sync") (result i32)
                global.get $secret if call $no
                else i32.const 1 global.set $secret call $yes end i32.const 0)
        )"#,
        );
        cfg.wasm_bytes = Arc::new(wat.into_bytes());
        cfg.offline_cache = true;
        cfg
    }

    #[test]
    fn local_primary_unlock_requires_effective_network_isolation() {
        use rosec_core::Provider;

        let cfg = config();
        let provider = crate::WasmProvider::new(cfg.clone()).unwrap();
        assert!(provider.primary_unlock_is_local());

        let mut with_network = cfg;
        with_network.id = "local".into();
        with_network.allowed_hosts = vec!["example.test".into()];
        assert!(
            !crate::WasmProvider::new(with_network)
                .unwrap()
                .primary_unlock_is_local()
        );

        let with_probe = cache_fixture_config(true);
        assert!(
            !crate::WasmProvider::new(with_probe)
                .unwrap()
                .primary_unlock_is_local()
        );
    }

    #[test]
    fn unchanged_sync_renews_vault_cache_only_on_success() {
        use crate::cache::{self, StoreKind};
        use rosec_core::{Provider, UnlockInput};
        use std::time::SystemTime;
        cache::tests::with_tmp_home(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let cfg = cache_fixture_config(false);
                let id = cfg.id.clone();
                let provider = crate::WasmProvider::new(cfg).unwrap();
                provider
                    .unlock(UnlockInput::Password("pw".to_string().into()))
                    .await
                    .unwrap();

                let machine = rosec_core::machine_key::load_or_create().unwrap();
                let key = cache::derive_cache_key(&machine, "pw", &id).unwrap();
                let (snapshot, _) = cache::read_cache_file(&id, &key, Duration::ZERO)
                    .unwrap()
                    .unwrap();
                let old = SystemTime::now() - Duration::from_secs(20 * 86_400);
                cache::write_store_file_at(&id, &key, &snapshot, StoreKind::Vault, old).unwrap();

                provider.sync().await.unwrap();
                let (renewed, confirmed) =
                    cache::read_cache_file(&id, &key, cache::DEFAULT_MAX_CACHE_AGE)
                        .unwrap()
                        .unwrap();
                assert_eq!(renewed, snapshot);
                assert!(confirmed > old);

                let path = cache::store_file_path(&id, StoreKind::Vault).unwrap();
                let before = std::fs::read(&path).unwrap();
                assert!(provider.sync().await.is_err());
                assert_eq!(std::fs::read(path).unwrap(), before);
            });
        });
    }

    #[test]
    fn guest_memory_limit_preserves_snapshot_and_recovers_after_oversized_sync() {
        use crate::cache::{self, StoreKind};
        use rosec_core::{Provider, UnlockInput};

        cache::tests::with_tmp_home(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let mut cfg = cache_fixture_config(false);
                let wat = std::str::from_utf8(&cfg.wasm_bytes)
                    .unwrap()
                    .replace("(global $secret", "(memory 1) (global $secret")
                    .replace("if call $no", "if i32.const 64 memory.grow drop call $yes");
                cfg.wasm_bytes = Arc::new(wat.into_bytes());
                cfg.wasm_memory_limit_mib = 2.try_into().unwrap();
                let path = cache::store_file_path(&cfg.id, StoreKind::Vault).unwrap();
                let provider = crate::WasmProvider::new(cfg.clone()).unwrap();
                provider
                    .unlock(UnlockInput::Password("pw".to_string().into()))
                    .await
                    .unwrap();
                provider.sync().await.unwrap();
                let snapshot = std::fs::read(&path).unwrap();
                let failed = Arc::new(AtomicBool::new(false));
                let signal = Arc::clone(&failed);
                provider
                    .set_event_callbacks(rosec_core::ProviderCallbacks {
                        on_sync_failed: Some(Arc::new(move || {
                            signal.store(true, Ordering::SeqCst)
                        })),
                        ..Default::default()
                    })
                    .unwrap();
                let error = provider.sync().await.unwrap_err();
                assert!(failed.load(Ordering::SeqCst));
                assert!(
                    error.to_string().contains("wasm_memory_limit_mib"),
                    "{error}"
                );
                assert_eq!(std::fs::read(&path).unwrap(), snapshot);
                provider.sync().await.unwrap(); // first sync on the recreated guest
                drop(provider);

                cfg.wasm_memory_limit_mib = 8.try_into().unwrap();
                let provider = crate::WasmProvider::new(cfg).unwrap();
                provider.sync().await.unwrap();
                provider.sync().await.unwrap(); // identical growth now fits
            });
        });
    }

    #[test]
    fn disabled_offline_cache_skips_writes_even_with_unlimited_age() {
        use crate::cache::{self, StoreKind};
        use rosec_core::{Provider, UnlockInput};

        cache::tests::with_tmp_home(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let mut cfg = cache_fixture_config(false);
                cfg.offline_cache = false;
                cfg.cache.max_age_days = 0;
                let path = cache::store_file_path(&cfg.id, StoreKind::Vault).unwrap();
                let provider = crate::WasmProvider::new(cfg).unwrap();
                provider
                    .unlock(UnlockInput::Password("pw".to_string().into()))
                    .await
                    .unwrap();
                provider.sync().await.unwrap();
                assert!(!path.exists());
            });
        });
    }

    #[test]
    fn offline_unlock_enforces_each_providers_cache_age_without_renewal() {
        use crate::cache::{self, StoreKind};
        use rosec_core::{Provider, UnlockInput, config::Config};
        use std::time::SystemTime;
        let policies: Config = toml::from_str(
            r#"
            [[provider]]
            id = "work"
            kind = "test"
            [provider.cache]
            max_age_days = 2
            [[provider]]
            id = "personal"
            kind = "test"
            [provider.cache]
            max_age_days = 30
            [[provider]]
            id = "unlimited"
            kind = "test"
            [provider.cache]
            max_age_days = 0
            [[provider]]
            id = "default"
            kind = "test"
        "#,
        )
        .unwrap();
        cache::tests::with_tmp_home(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let now = SystemTime::now();
                let machine = rosec_core::machine_key::load_or_create().unwrap();
                let template = cache_fixture_config(true);
                // Exercise overrides and the omitted policy on the restore path.
                for (entry, (age_days, expires)) in policies.provider.into_iter().zip([
                    (5, true),
                    (15, false),
                    (365, false),
                    (11, true),
                ]) {
                    let old = now - Duration::from_secs(age_days * 86_400);
                    let key = cache::derive_cache_key(&machine, "pw", &entry.id).unwrap();
                    cache::write_store_file_at(&entry.id, &key, b"dmF1bHQ=", StoreKind::Vault, old)
                        .unwrap();
                    let path = cache::store_file_path(&entry.id, StoreKind::Vault).unwrap();
                    let before = std::fs::read(&path).unwrap();
                    let cfg = crate::WasmProviderConfig {
                        id: entry.id,
                        cache: entry.cache,
                        ..template.clone()
                    };
                    let provider = crate::WasmProvider::new(cfg).unwrap();
                    let result = provider
                        .unlock(UnlockInput::Password("pw".to_string().into()))
                        .await;
                    if expires {
                        assert!(
                            result
                                .unwrap_err()
                                .to_string()
                                .contains("offline cache expired")
                        );
                    } else {
                        result.unwrap();
                        assert_eq!(
                            provider.last_synced_at().unwrap().timestamp(),
                            chrono::DateTime::<chrono::Utc>::from(old).timestamp()
                        );
                    }
                    assert_eq!(std::fs::read(path).unwrap(), before);
                }
            });
        });
    }

    #[test]
    fn login_password_restores_a_fresh_snapshot_without_guest_authentication() {
        use crate::cache::{self, StoreKind};
        use rosec_core::{Capability, LoginPasswordSlotAction, Provider, UnlockInput};
        use std::time::SystemTime;

        cache::tests::with_tmp_home(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let mut config = cache_fixture_config(false);
                config.kind = "bitwarden-pm".into();
                config
                    .options
                    .insert("email".into(), "alice@example.test".into());
                config
                    .options
                    .insert("device_id".into(), "test-device".into());
                let mut wat = String::from_utf8((*config.wasm_bytes).clone()).unwrap();
                wat.pop();
                wat.push_str(r#"(func (export "lock") (result i32) call $yes i32.const 0))"#);
                config.wasm_bytes = Arc::new(wat.into_bytes());

                let provider = crate::enrollment::fixture_provider(config.clone());
                let cache_id = provider.cache_id().to_owned();
                assert!(provider.capabilities().contains(&Capability::LoginPassword));
                assert!(provider.login_password_slot().unwrap().is_none());
                let primary = || UnlockInput::Password("primary".to_string().into());

                let handle = provider
                    .authenticate_login_password_slot(primary(), LoginPasswordSlotAction::Enroll)
                    .await
                    .unwrap();
                let peer = crate::enrollment::fixture_provider(config.clone());
                peer.unlock(UnlockInput::Password("rotated-primary".to_owned().into()))
                    .await
                    .unwrap();
                assert!(
                    provider
                        .enroll_login_password(handle, "login".to_owned().into(), "PAM".into())
                        .await
                        .is_err()
                );
                let handle = provider
                    .authenticate_login_password_slot(primary(), LoginPasswordSlotAction::Enroll)
                    .await
                    .unwrap();
                // The daemon can finish a scheduled sync while the terminal waits for PAM.
                provider.sync().await.unwrap();
                let entry = provider
                    .enroll_login_password(handle, "login".to_string().into(), "PAM".into())
                    .await
                    .unwrap();
                assert!(
                    provider
                        .enroll_login_password(handle, "other".to_string().into(), "PAM".into())
                        .await
                        .is_err()
                );
                let directory = cache::store_file_path(&cache_id, StoreKind::Vault).unwrap();
                let wrapper = std::fs::read_dir(directory.parent().unwrap())
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .find(|path| path.extension().is_some_and(|ext| ext == "login-slots"))
                    .unwrap();
                let original_wrapper = std::fs::read(&wrapper).unwrap();
                drop(provider);

                // Older guests must never turn a previously enrolled account
                // into a candidate for PAM primary authentication.
                for export in ["restore_cache", "capabilities"] {
                    let mut older = config.clone();
                    let wat = std::str::from_utf8(&config.wasm_bytes).unwrap().replace(
                        &format!(r#"(export "{export}")"#),
                        r#"(export "unavailable")"#,
                    );
                    older.wasm_bytes = Arc::new(wat.into_bytes());
                    let guest = crate::enrollment::fixture_provider(older);
                    assert!(!guest.capabilities().contains(&Capability::LoginPassword));
                    assert!(matches!(
                        guest.login_password_recovery(),
                        Err(ProviderError::Locked)
                    ));
                }

                let mut no_auth = config.clone();
                let wat = String::from_utf8((*config.wasm_bytes).clone())
                    .unwrap()
                    .replace(
                        r#"(export "unlock") (result i32) call $yes i32.const 0"#,
                        r#"(export "unlock") (result i32) unreachable"#,
                    );
                no_auth.wasm_bytes = Arc::new(wat.into_bytes());
                let reopened = crate::enrollment::fixture_provider(no_auth.clone());
                assert_eq!(
                    reopened.login_password_slot().unwrap(),
                    Some((entry.clone(), "PAM".into()))
                );
                assert!(matches!(
                    reopened
                        .unlock_with_login_password("wrong".to_string().into())
                        .await,
                    Err(ProviderError::AuthFailed)
                ));
                let seed = std::path::PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap())
                    .join("rosec/machine-key");
                let saved = seed.with_extension("backup");
                std::fs::rename(&seed, &saved).unwrap();
                assert!(matches!(
                    reopened
                        .unlock_with_login_password("login".to_owned().into())
                        .await,
                    Err(ProviderError::AuthFailed)
                ));
                std::fs::rename(saved, seed).unwrap();
                reopened
                    .unlock_with_login_password("login".to_string().into())
                    .await
                    .unwrap();
                reopened
                    .change_login_password("login".to_string().into(), "new".to_string().into())
                    .await
                    .unwrap();
                assert!(matches!(
                    reopened
                        .unlock_with_login_password("login".to_string().into())
                        .await,
                    Err(ProviderError::AuthFailed)
                ));
                let rotated_wrapper = std::fs::read(&wrapper).unwrap();
                std::fs::write(&wrapper, &original_wrapper).unwrap();
                let recovered = crate::enrollment::fixture_provider(no_auth.clone());
                assert!(recovered.login_password_slot().unwrap().is_none());
                assert!(matches!(
                    recovered
                        .unlock_with_login_password("login".to_owned().into())
                        .await,
                    Err(ProviderError::NotFound)
                ));
                std::fs::write(&wrapper, &rotated_wrapper).unwrap();
                drop(reopened);

                let machine = rosec_core::machine_key::load_or_create().unwrap();
                let key = cache::derive_cache_key(&machine, "primary", &cache_id).unwrap();
                let old = SystemTime::now() - Duration::from_secs(20 * 86_400);
                cache::write_store_file_at(&cache_id, &key, b"dmF1bHQ=", StoreKind::Vault, old)
                    .unwrap();
                let restarted = crate::enrollment::fixture_provider(no_auth.clone());
                let error = restarted
                    .unlock_with_login_password("new".to_string().into())
                    .await
                    .unwrap_err();
                assert!(error.to_string().contains("offline cache expired"));
                assert!(restarted.login_password_slot().unwrap().is_some());
                drop(restarted);

                no_auth.offline_cache = false;
                let disabled = crate::enrollment::fixture_provider(no_auth);
                assert!(!disabled.capabilities().contains(&Capability::LoginPassword));
                assert!(matches!(
                    disabled
                        .unlock_with_login_password("new".to_string().into())
                        .await,
                    Err(ProviderError::NotSupported)
                ));
                drop(disabled);

                let snapshot = cache::store_file_path(&cache_id, StoreKind::Vault).unwrap();
                std::fs::remove_file(&snapshot).unwrap();
                std::fs::create_dir(&snapshot).unwrap();
                let provider = crate::enrollment::fixture_provider(config.clone());
                provider.unlock(primary()).await.unwrap();
                let lock_events = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                provider
                    .set_event_callbacks(rosec_core::ProviderCallbacks {
                        on_locked: Some(Arc::new({
                            let lock_events = Arc::clone(&lock_events);
                            move || {
                                lock_events.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        })),
                        ..Default::default()
                    })
                    .unwrap();
                let error = provider
                    .authenticate_login_password_slot(primary(), LoginPasswordSlotAction::Enroll)
                    .await
                    .unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("Could not write a fresh offline snapshot")
                );
                assert_eq!(lock_events.load(std::sync::atomic::Ordering::Relaxed), 1);
                assert!(provider.login_password_slot().unwrap().is_some());

                let handle = provider
                    .authenticate_login_password_slot(primary(), LoginPasswordSlotAction::Remove)
                    .await
                    .unwrap();
                assert!(matches!(
                    provider
                        .enroll_login_password(handle, "login".to_string().into(), "PAM".into())
                        .await,
                    Err(ProviderError::AuthFailed)
                ));
                provider
                    .remove_login_password(handle, &entry)
                    .await
                    .unwrap();
                assert!(provider.login_password_slot().unwrap().is_none());
                assert!(snapshot.is_dir());
                std::fs::remove_dir(&snapshot).unwrap();

                cache::write_store_file_at(
                    &cache_id,
                    &key,
                    b"dmF1bHQ=",
                    StoreKind::Vault,
                    SystemTime::now(),
                )
                .unwrap();
                std::fs::write(&wrapper, &rotated_wrapper).unwrap();
                let restored = crate::enrollment::fixture_provider(config.clone());
                let error = restored
                    .unlock_with_login_password("new".to_owned().into())
                    .await
                    .unwrap_err();
                assert!(error.to_string().contains("Local unlock is suspended"));
                drop(restored);

                let handle = provider
                    .authenticate_login_password_slot(primary(), LoginPasswordSlotAction::Enroll)
                    .await
                    .unwrap();
                provider.lock().await.unwrap();
                let error = provider
                    .enroll_login_password(handle, "login".to_string().into(), "PAM".into())
                    .await
                    .unwrap_err();
                assert!(matches!(
                    error,
                    ProviderError::AuthFailed | ProviderError::Locked
                ));

                let handle = provider
                    .authenticate_login_password_slot(primary(), LoginPasswordSlotAction::Enroll)
                    .await
                    .unwrap();
                provider
                    .enroll_login_password(handle, "login".to_string().into(), "PAM".into())
                    .await
                    .unwrap();
                let rotated = provider
                    .authenticate_login_password_slot(
                        UnlockInput::Password("rotated-primary".to_owned().into()),
                        LoginPasswordSlotAction::Enroll,
                    )
                    .await
                    .unwrap();
                provider
                    .enroll_login_password(rotated, "login".to_owned().into(), "PAM".into())
                    .await
                    .unwrap();
                provider.lock().await.unwrap();
                provider
                    .unlock_with_login_password("login".to_owned().into())
                    .await
                    .unwrap();
                provider.lock_after_remote_logout().await.unwrap();
                assert!(matches!(
                    provider
                        .unlock_with_login_password("login".to_string().into())
                        .await,
                    Err(ProviderError::NotFound)
                ));
                drop(provider);
                let restarted = crate::enrollment::fixture_provider(config);
                assert!(restarted.login_password_slot().unwrap().is_none());
                assert!(matches!(
                    restarted
                        .unlock_with_login_password("login".to_string().into())
                        .await,
                    Err(ProviderError::NotFound)
                ));
                let grant = restarted
                    .authenticate_login_password_slot(primary(), LoginPasswordSlotAction::Enroll)
                    .await
                    .unwrap();
                let root = std::path::PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap())
                    .join("fixture.toml");
                crate::enrollment::detach(&root, restarted.id()).unwrap();
                assert!(matches!(
                    restarted
                        .enroll_login_password(grant, "login".to_owned().into(), "PAM".into())
                        .await,
                    Err(ProviderError::Locked)
                ));
            });
        });
    }

    #[test]
    fn security_keys_and_login_password_share_cache_policy() {
        use rosec_core::{HardwareCredential, LoginPasswordSlotAction, Provider, UnlockInput};

        crate::cache::tests::with_tmp_home(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                for kind in ["bitwarden-pm", "protonpass"] {
                    let temp = tempfile::tempdir().unwrap();
                    let path = temp.path().join("config.toml");
                    let mut cfg = cache_fixture_config(false);
                    cfg.kind = kind.into();
                    cfg.id = format!("test-{kind}");
                    if kind == "bitwarden-pm" {
                        cfg.options
                            .insert("email".into(), "user@example.test".into());
                        cfg.options.insert("device_id".into(), "test-device".into());
                    }
                    let text = format!(
                        "[[provider]]\nid='{}'\nkind='{kind}'\noffline_cache=true\n",
                        cfg.id
                    );
                    std::fs::write(&path, &text).unwrap();
                    let config: rosec_core::config::Config = toml::from_str(&text).unwrap();
                    let open = || {
                        crate::WasmProvider::new_for_config(cfg.clone(), &path, &config.provider[0])
                            .unwrap()
                    };
                    let provider = open();
                    let primary = || UnlockInput::Password("primary".to_owned().into());
                    if kind == "protonpass" {
                        provider
                            .unlock(UnlockInput::WithRegistration {
                                password: "primary".to_owned().into(),
                                registration_fields: std::collections::HashMap::from([(
                                    "personal_access_token".into(),
                                    "fixture-token".to_owned().into(),
                                )]),
                            })
                            .await
                            .unwrap();
                    }
                    let mut ids = Vec::new();
                    for idx in [1u8, 2] {
                        let grant = provider
                            .authenticate_login_password_slot(
                                primary(),
                                LoginPasswordSlotAction::Enroll,
                            )
                            .await
                            .unwrap();
                        ids.push(
                            provider
                                .enroll_cache_hardware(
                                    grant,
                                    [idx; 32].into(),
                                    format!("key {idx}"),
                                    HardwareCredential {
                                        credential_id: vec![idx],
                                        salt: [idx; 32],
                                    },
                                )
                                .await
                                .unwrap(),
                        );
                    }
                    assert!(provider.login_password_slot().unwrap().is_none());
                    let grant = provider
                        .authenticate_login_password_slot(
                            primary(),
                            LoginPasswordSlotAction::Enroll,
                        )
                        .await
                        .unwrap();
                    let login = provider
                        .enroll_login_password(grant, "login".to_owned().into(), "PAM".into())
                        .await
                        .unwrap();
                    provider
                        .unlock_hardware_entry(&ids[0], &[1; 32])
                        .await
                        .unwrap();
                    let status = provider.status().await.unwrap();
                    assert!(
                        !status.locked && !status.cached,
                        "lost the live {kind} session"
                    );
                    provider.sync().await.unwrap();
                    drop(provider);
                    let provider = open();
                    assert_eq!(provider.hardware_entries().await.unwrap().len(), 2);
                    assert!(matches!(
                        provider.unlock_hardware_entry(&ids[0], &[2; 32]).await,
                        Err(ProviderError::AuthFailed)
                    ));
                    provider
                        .unlock_hardware_entry(&ids[0], &[1; 32])
                        .await
                        .unwrap();
                    provider
                        .unlock_with_login_password("login".to_owned().into())
                        .await
                        .unwrap();
                    let cache_path = crate::cache::store_file_path(
                        provider.cache_id(),
                        crate::cache::StoreKind::Vault,
                    )
                    .unwrap();
                    let slot_path = std::fs::read_dir(cache_path.parent().unwrap())
                        .unwrap()
                        .map(|entry| entry.unwrap().path())
                        .find(|path| path.extension().is_some_and(|ext| ext == "login-slots"))
                        .expect("enrolled login wrapper");
                    let password_slot = std::fs::read(&slot_path).unwrap();
                    std::fs::write(&slot_path, b"invalid password wrapper").unwrap();
                    let remove = async |id: &str| {
                        let grant = provider
                            .authenticate_login_password_slot(
                                primary(),
                                LoginPasswordSlotAction::Remove,
                            )
                            .await
                            .unwrap();
                        provider.remove_login_password(grant, id).await.unwrap();
                    };
                    assert!(provider.login_password_slot().is_err());
                    let marker = slot_path.with_extension("login-slots.pending");
                    std::fs::write(&marker, b"").unwrap();
                    assert!(provider.hardware_entries().await.unwrap().is_empty());
                    let stored = provider.cache_hardware_enrollments().await.unwrap();
                    assert_eq!(stored.len(), 2);
                    assert!(stored.iter().all(|(_, _, suspended)| *suspended));
                    let removed = &stored
                        .iter()
                        .find(|(_, label, _)| label == "key 1")
                        .unwrap()
                        .0;
                    remove(removed).await;
                    let remaining = provider.cache_hardware_enrollments().await.unwrap();
                    assert_eq!(remaining, vec![(ids[1].clone(), "key 2".into(), true)]);
                    assert!(provider.hardware_entries().await.unwrap().is_empty());
                    std::fs::remove_file(&marker).unwrap();
                    std::fs::write(&slot_path, &password_slot).unwrap();
                    remove(&login).await;
                    assert!(provider.login_password_slot().unwrap().is_none());
                    assert!(
                        provider
                            .unlock_hardware_entry(&ids[0], &[1; 32])
                            .await
                            .is_err()
                    );
                    provider
                        .unlock_hardware_entry(&ids[1], &[2; 32])
                        .await
                        .unwrap();
                    if kind == "bitwarden-pm" {
                        use crate::cache::{StoreKind, derive_cache_key, write_store_file_at};
                        let machine = rosec_core::machine_key::load_or_create().unwrap();
                        let key =
                            derive_cache_key(&machine, "primary", provider.cache_id()).unwrap();
                        let old = std::time::SystemTime::now() - Duration::from_secs(20 * 86_400);
                        write_store_file_at(
                            provider.cache_id(),
                            &key,
                            b"dmF1bHQ=",
                            StoreKind::Vault,
                            old,
                        )
                        .unwrap();
                        let provider = open(); // A locked instance must enforce snapshot expiry.
                        let error = provider
                            .unlock_hardware_entry(&ids[1], &[2; 32])
                            .await
                            .unwrap_err();
                        assert!(
                            error.to_string().contains("offline cache expired"),
                            "{error}"
                        );
                    }
                    provider.lock_after_remote_logout().await.unwrap();
                    let reopened = open();
                    assert!(reopened.hardware_entries().await.unwrap().is_empty());
                    assert!(
                        reopened
                            .unlock_hardware_entry(&ids[1], &[2; 32])
                            .await
                            .is_err()
                    );
                }
            });
        });
    }

    #[test]
    fn proton_online_unlock_uses_saved_registration_during_cache_cleanup() {
        use rosec_core::{Capability, Provider, UnlockInput};
        use std::fs;

        crate::cache::tests::with_tmp_home(|| {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                let tmp = tempfile::tempdir().unwrap();
                let path = tmp.path().join("config.toml");
                let mut cfg = cache_fixture_config(false);
                cfg.kind = "protonpass".into();
                let open = |enabled| {
                    fs::write(
                        &path,
                        format!(
                            "[[provider]]\nid='{}'\nkind='protonpass'\noffline_cache={enabled}\n",
                            cfg.id
                        ),
                    )
                    .unwrap();
                    let entry = rosec_core::config_load::load(&path)
                        .unwrap()
                        .config
                        .provider
                        .remove(0);
                    let mut config = cfg.clone();
                    config.offline_cache = enabled;
                    crate::WasmProvider::new_for_config(config, &path, &entry).unwrap()
                };
                let provider = open(true);
                provider
                    .unlock(UnlockInput::WithRegistration {
                        password: "primary".to_owned().into(),
                        registration_fields: std::collections::HashMap::from([(
                            "personal_access_token".into(),
                            "test-token".to_owned().into(),
                        )]),
                    })
                    .await
                    .unwrap();
                let snapshot = crate::cache::store_file_path(
                    provider.cache_id(),
                    crate::cache::StoreKind::Vault,
                )
                .unwrap();
                drop(provider);
                fs::remove_file(&snapshot).unwrap();
                fs::create_dir(&snapshot).unwrap();
                drop(open(false));
                let pending = open(true);
                assert!(!pending.capabilities().contains(&Capability::LoginPassword));
                pending
                    .unlock(UnlockInput::Password("primary".to_owned().into()))
                    .await
                    .unwrap();
                assert!(snapshot.is_dir());
                fs::remove_dir(&snapshot).unwrap();
                // Simulate a legacy revocation marker that cannot be unlinked.
                let enrollments = crate::cache::data_directory().unwrap().join("enrollments");
                let scope = fs::read_dir(enrollments)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
                let marker = scope.join(format!("{}.revoke", cfg.id));
                fs::create_dir(&marker).unwrap();
                let still_pending = open(true);
                still_pending
                    .unlock(UnlockInput::Password("primary".to_owned().into()))
                    .await
                    .unwrap();
                assert!(
                    !still_pending
                        .capabilities()
                        .contains(&Capability::LoginPassword)
                );
                fs::remove_dir(marker).unwrap();
                let mut loaded = rosec_core::config_load::load(&path).unwrap().config;
                crate::enrollment::tests::reconcile(&path, &mut loaded).unwrap();
                assert!(pending.capabilities().contains(&Capability::LoginPassword));
            });
        });
    }

    #[test]
    fn provider_registration_survives_restart_and_rejects_wrong_password() {
        use rosec_core::{Provider, UnlockInput};
        use zeroize::Zeroizing;
        let mut cfg = config();
        let mut wat = String::from_utf8((*cfg.wasm_bytes).clone()).unwrap();
        wat = wat.replacen(
            "(module",
            "(module (import \"extism:host/env\" \"input_length\" (func $length (result i64)))",
            1,
        );
        wat.pop();
        wat.push_str(&reply("yes", r#"{"ok":true}"#));
        wat.push_str(&reply(
            "registration",
            r#"{"ok":false,"error_kind":"registration_required"}"#,
        ));
        wat.push_str(&reply(
            "locked",
            r#"{"locked":true,"last_sync_epoch_secs":null}"#,
        ));
        wat.push_str(&reply(
            "unlocked",
            r#"{"locked":false,"last_sync_epoch_secs":null}"#,
        ));
        wat.push_str(
            r#"
            (func (export "unlock") (result i32)
                call $length i64.const 100 i64.gt_u
                if i32.const 1 global.set $secret call $yes
                else i32.const 0 global.set $secret call $registration end i32.const 0)
            (func (export "lock") (result i32)
                i32.const 0 global.set $secret call $yes i32.const 0)
            (func (export "status") (result i32)
                global.get $secret if call $unlocked else call $locked end i32.const 0)
        )"#,
        );
        cfg.wasm_bytes = Arc::new(wat.into_bytes());
        let _env_guard = crate::TEST_ENV_MUTEX.lock().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("XDG_DATA_HOME");
        unsafe {
            std::env::set_var("XDG_DATA_HOME", temp.path());
        }
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let provider = crate::WasmProvider::new(cfg.clone()).unwrap();
            provider
                .unlock(UnlockInput::WithRegistration {
                    password: Zeroizing::new("local-passphrase".into()),
                    registration_fields: [(
                        "personal_access_token".into(),
                        Zeroizing::new("synthetic-personal-access-token".into()),
                    )]
                    .into(),
                })
                .await
                .unwrap();
            assert!(!provider.status().await.unwrap().locked);
            provider.lock().await.unwrap();
            assert!(provider.status().await.unwrap().locked);
            drop(provider);
            let restarted = crate::WasmProvider::new(cfg).unwrap();
            assert!(
                restarted
                    .unlock(UnlockInput::Password(Zeroizing::new("wrong".into())))
                    .await
                    .is_err()
            );
            assert!(restarted.status().await.unwrap().locked);
            restarted
                .unlock(UnlockInput::Password(Zeroizing::new(
                    "local-passphrase".into(),
                )))
                .await
                .unwrap();
            assert!(!restarted.status().await.unwrap().locked);
            restarted.lock().await.unwrap();
        });
        match previous {
            Some(value) => unsafe {
                std::env::set_var("XDG_DATA_HOME", value);
            },
            None => unsafe {
                std::env::remove_var("XDG_DATA_HOME");
            },
        }
    }

    #[tokio::test]
    async fn dispatch_distinguishes_a_full_queue_from_a_started_call() {
        let (worker, _) = WasmWorker::spawn(config()).unwrap();
        let (entered, entered_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        assert!(
            worker
                .tx
                .try_send(Box::new(move |_, _| {
                    let _ = entered.send(());
                    let _ = release_rx.recv();
                }))
                .is_ok()
        );
        entered_rx.await.unwrap();
        for _ in 1..CALL_CHANNEL_CAPACITY {
            assert!(worker.tx.try_send(Box::new(|_, _| {})).is_ok());
        }
        let (drained, drained_rx) = tokio::sync::oneshot::channel();
        assert!(
            worker
                .tx
                .try_send(Box::new(move |_, _| {
                    let _ = drained.send(());
                }))
                .is_ok()
        );

        let result = worker
            .dispatch_for_generation(worker.generation(), |_| (Ok(()), CallOutcome::Clean))
            .await;
        let _ = release.send(());
        assert!(
            matches!(result, Err(ProviderError::Unavailable(message)) if message.contains("busy"))
        );
        drained_rx.await.unwrap();

        let result = worker
            .dispatch_for_generation(worker.generation(), |_| {
                (Err::<(), _>(ProviderError::AuthFailed), CallOutcome::Clean)
            })
            .await;
        assert!(matches!(result, Ok(Err(ProviderError::AuthFailed))));
    }

    #[tokio::test]
    async fn dispatch_reports_a_discarded_queued_call_as_unstarted() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        let (worker, _) = WasmWorker::spawn(config()).unwrap();
        let (entered, entered_rx) = tokio::sync::oneshot::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        assert!(
            worker
                .tx
                .try_send(Box::new(move |_, _| {
                    let _ = entered.send(());
                    let _ = release_rx.recv();
                }))
                .is_ok()
        );
        entered_rx.await.unwrap();

        let queued = worker.dispatch_for_generation::<(), _>(worker.generation(), |_| {
            panic!("a discarded call reached the guest")
        });
        tokio::pin!(queued);
        poll_fn(|cx| {
            assert!(queued.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        worker.invalidate();
        let _ = release.send(());

        assert!(matches!(queued.await, Err(ProviderError::Locked)));
    }

    #[tokio::test]
    async fn caller_timeout_discards_active_guest() {
        let (worker, _) = WasmWorker::spawn(config()).unwrap();
        let result = worker
            .call_with_timeout(Duration::from_millis(50), |p| {
                let result = p.call::<(), Vec<u8>>("spin", ());
                (
                    result.map_err(|_| ProviderError::Locked),
                    CallOutcome::PluginCallFailed,
                )
            })
            .await;
        assert!(result.is_err());
        tokio::time::timeout(Duration::from_secs(5), locked(&worker))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn idle_lock_runs_guest_cleanup_before_discarding_instance() {
        let mut cfg = config();
        let mut wat = String::from_utf8((*cfg.wasm_bytes).clone())
            .unwrap()
            .replace("(func (export \"init\")", "(func $ok (export \"init\")");
        wat.pop();
        wat.push_str(
            r#"(func (export "lock") (result i32)
            global.get $secret i32.eqz if unreachable end call $ok) )"#,
        );
        cfg.wasm_bytes = Arc::new(wat.into_bytes());
        let (worker, _) = WasmWorker::spawn(cfg).unwrap();
        invoke(&worker, "set").await.unwrap();
        assert!(worker.lock().await.unwrap().ok);
        locked(&worker).await;
    }

    #[tokio::test]
    async fn watch_trap_publishes_lock_and_discards_guest_state() {
        use rosec_core::{Provider, ProviderCallbacks, UnlockInput};

        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().canonicalize().unwrap();
        let mut cfg = config();
        let mut wat = std::str::from_utf8(&cfg.wasm_bytes).unwrap().replacen(
            "(module",
            r#"(module (import "extism:host/user" "register_watch" (func $watch (param i64)))"#,
            1,
        );
        wat.pop();
        // Hand the allocated path to the host import instead of returning it.
        wat.push_str(
            &reply("subscribe", path.to_str().unwrap()).replace("call $output", "drop call $watch"),
        );
        wat.push_str(&reply("ok", r#"{"ok":true}"#));
        wat.push_str(&reply("locked", r#"{"locked":true}"#));
        wat.push_str(&reply("unlocked", r#"{"locked":false}"#));
        wat.push_str(
            r#"
            (func (export "unlock") (result i32)
                call $subscribe i32.const 1 global.set $secret call $ok i32.const 0)
            (func (export "status") (result i32)
                global.get $secret if call $unlocked else call $locked end i32.const 0)
            (func (export "on_path_changed") (result i32) unreachable))"#,
        );
        cfg.kind = "keepassxc-file".into();
        cfg.allowed_files.push(path);
        cfg.wasm_bytes = Arc::new(wat.into_bytes());
        let provider = Arc::new(crate::WasmProvider::new(cfg).unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let weak = Arc::downgrade(&provider);
        provider
            .set_event_callbacks(ProviderCallbacks {
                on_locked: Some(Arc::new(move || {
                    let provider = weak.upgrade().unwrap();
                    provider
                        .set_event_callbacks(ProviderCallbacks::default())
                        .unwrap();
                    let _ = tx.send(());
                })),
                ..Default::default()
            })
            .unwrap();
        provider
            .unlock(UnlockInput::Password("test".to_owned().into()))
            .await
            .unwrap();
        assert!(!provider.status().await.unwrap().locked);
        std::fs::write(file.path(), "changed").unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("lost guest sessions must evict cached keys")
            .unwrap();
        assert!(provider.status().await.unwrap().locked);
    }

    #[tokio::test]
    async fn traps_and_panics_discard_guest_state() {
        let (worker, _) = WasmWorker::spawn(config()).unwrap();
        assert!(invoke(&worker, "trap").await.is_err());
        locked(&worker).await;
        let result: Result<(), _> = worker
            .call(|p| {
                p.call::<(), Vec<u8>>("set", ()).unwrap();
                panic!("synthetic panic");
            })
            .await;
        assert!(result.is_err());
        locked(&worker).await;
        // Deserialization failure also resets the instance.
        invoke(&worker, "set").await.unwrap();
        assert!(
            worker
                .call_json_no_input::<SimpleResponse>("read")
                .await
                .is_err()
        );
        locked(&worker).await;
    }

    #[tokio::test]
    async fn cancelled_unlock_and_explicit_invalidation_cannot_leave_secrets() {
        let (worker, _) = WasmWorker::spawn(config()).unwrap();
        let worker = Arc::new(worker);
        let started = Arc::new(AtomicBool::new(false));
        let run = Arc::clone(&worker);
        let signal = Arc::clone(&started);
        let task = tokio::spawn(async move {
            run.call(move |p| {
                signal.store(true, Ordering::SeqCst);
                let result = p.call::<(), Vec<u8>>("spin", ());
                (
                    result.map_err(|_| ProviderError::Locked),
                    CallOutcome::PluginCallFailed,
                )
            })
            .await
        });
        while !started.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        // Let execution enter the guest before dropping the waiting future.
        tokio::time::sleep(Duration::from_millis(20)).await;
        task.abort();
        let _ = task.await;
        tokio::time::timeout(Duration::from_secs(5), locked(&worker))
            .await
            .unwrap();
        invoke(&worker, "set").await.unwrap();
        let old_generation = worker.generation();
        worker.invalidate();
        let stale: Result<(), _> = worker
            .call_for_generation(old_generation, |_| {
                panic!("a pre-lock authentication retry must not execute");
            })
            .await;
        assert!(matches!(stale, Err(ProviderError::Locked)));
        locked(&worker).await;
    }

    #[tokio::test]
    async fn bounded_queue_is_nonblocking_and_abandoned_work_is_skipped() {
        let (worker, _) = WasmWorker::spawn(config()).unwrap();
        let worker = Arc::new(worker);
        let (release_tx, release_rx) = cb::bounded(0);
        let (started_tx, started_rx) = oneshot::channel();
        let run = Arc::clone(&worker);
        let active = tokio::spawn(async move {
            run.call(move |_| {
                let _ = started_tx.send(());
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                (Ok(()), CallOutcome::Clean)
            })
            .await
        });
        started_rx.await.unwrap();
        let executed = Arc::new(AtomicBool::new(false));
        let mut queued = Vec::new();
        for _ in 0..CALL_CHANNEL_CAPACITY {
            let run = Arc::clone(&worker);
            let executed = Arc::clone(&executed);
            queued.push(tokio::spawn(async move {
                run.call(move |_| {
                    executed.store(true, Ordering::SeqCst);
                    (Ok(()), CallOutcome::Clean)
                })
                .await
            }));
        }
        tokio::task::yield_now().await;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                worker.call(|_| (Ok(()), CallOutcome::Clean))
            )
            .await
            .unwrap()
            .is_err()
        );
        for task in queued {
            task.abort();
            let _ = task.await;
        }
        release_tx.send(()).unwrap();
        let _ = active.await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !worker.tx.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        locked(&worker).await;
        assert!(!executed.load(Ordering::SeqCst));
    }
}
