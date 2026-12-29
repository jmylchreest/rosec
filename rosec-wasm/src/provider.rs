//! `WasmProvider` — wraps an Extism WASM plugin as a `rosec_core::Provider`.

use std::collections::HashMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use extism::Plugin;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tracing::{debug, info, warn};
use zeroize::{Zeroize, Zeroizing};

use rosec_core::{
    AttributeDescriptor, Attributes, AuthField, AuthFieldKind, Capability, Fido2CredentialMeta,
    Fido2KeyMaterial, ItemAttributes, ItemMeta, LoginPasswordRecovery, LoginPasswordSlotAction,
    Provider, ProviderCallbacks, ProviderError, ProviderStatus, RegistrationInfo, SecretBytes,
    SshKeyMeta, SshPrivateKeyMaterial, UnlockInput,
};

use crate::enrollment::{SessionCheckOutcome, SnapshotRevision};
use crate::protocol::{
    AuthFieldsResponse, CapabilitiesResponse, ErrorKind, Fido2CredentialListResponse,
    Fido2KeyRequest, Fido2KeyResponse, InitRequest, InitResponse, ItemAttributesResponse,
    ItemIdRequest, ItemListResponse, RegistrationInfoResponse, SearchRequest, SecretAttrRequest,
    SecretAttrResponse, SimpleResponse, SshKeyListResponse, SshPrivateKeyRequest,
    SshPrivateKeyResponse, StatusResponse, SyncResponse, UnlockRequest, WasmAttributeDescriptor,
    WasmFido2CredentialMeta, WasmSshKeyMeta,
};

/// Default guest execution budget, including slow KeePass KDFs. The worker
/// allows five more seconds for timeout propagation. Proton uses a tighter cap.
pub(crate) const GUEST_CALL_TIMEOUT: Duration = Duration::from_secs(180);

/// Configuration for constructing a `WasmProvider`.
#[derive(Debug, Clone)]
pub struct WasmProviderConfig {
    /// Unique provider ID (from config file).
    pub id: String,
    /// Human-readable provider name.
    pub name: String,
    /// Provider kind string (e.g. `"bitwarden-wasm"`).
    pub kind: String,
    /// Filesystem path of the `.wasm` plugin file (kept for log messages and
    /// recreate-after-trap; the live module is loaded from `wasm_bytes`).
    pub wasm_path: String,
    /// Verified WASM module bytes captured at discovery time. Loading from
    /// these bytes (rather than re-reading `wasm_path`) closes the
    /// verify-then-load TOCTOU window.
    pub wasm_bytes: Arc<Vec<u8>>,
    /// Allowed HTTP hosts the plugin may contact (e.g. `["*.bitwarden.com"]`).
    pub allowed_hosts: Vec<String>,
    pub wasm_memory_limit_mib: rosec_core::config::WasmMemoryLimitMiB,
    /// Filesystem paths the WASI sandbox may access.
    ///
    /// Each entry maps a host path to the guest-visible path.
    /// Prefix the host path with `ro:` for read-only access (recommended).
    /// Example: `("ro:/home/user/.local/share/keyrings", "/home/user/.local/share/keyrings")`
    pub allowed_paths: Vec<(String, std::path::PathBuf)>,
    /// Specific files the plugin may read via the `host_file` host functions.
    ///
    /// Unlike `allowed_paths` (WASI directory pre-opens), this is per-file
    /// scoping enforced by the host: only paths in this exact list are
    /// readable, and only via the dedicated `file_read` / `file_stat`
    /// host imports.  Used by providers like `keepassxc-file` that need
    /// access to a single, user-configured database file.
    ///
    /// Paths are canonicalised before comparison, so `..` and symlinks can't
    /// escape.
    pub allowed_files: Vec<std::path::PathBuf>,
    /// Opaque key-value options forwarded to the guest `init` function.
    pub options: HashMap<String, serde_json::Value>,
    /// Host-side gate for offline caching.  When `false`, cache export and
    /// offline unlock are suppressed even if the guest declares
    /// `Capability::OfflineCache`.  Defaults to `true`.
    pub offline_cache: bool,
    /// Host-side age policy for restoring an offline vault snapshot.
    pub cache: rosec_core::config::ProviderCacheConfig,
    /// TLS certificate verification mode for guest HTTP requests.
    pub tls_mode: rosec_core::config::TlsMode,
    /// TLS certificate verification mode for readiness probes.
    pub tls_mode_probe: rosec_core::config::TlsMode,
    /// Maximum seconds to wait for unlock (readiness probes + auth) in the
    /// parallel multi-provider unlock flow.  Defaults to 30.
    pub unlock_timeout_secs: u64,
}

/// Per-attempt auth-cache key; never retained across lock/unlock.
struct AuthCacheContext {
    key: crate::cache::CacheKey,
    authenticated: bool,
    max_age_secs: u64,
}

/// A `Provider` backed by an Extism WASM plugin.
///
/// All plugin calls go through a `Mutex<Plugin>` because `extism::Plugin`
/// is `Send + Sync` but `call` takes `&mut self`.
pub struct WasmProvider {
    user_facing_errors: bool,
    config: WasmProviderConfig,
    enrollment: Option<Arc<crate::enrollment::Enrollment>>,
    /// A configured account may have a slot even if this guest lacks its ABI.
    enrollment_unavailable: bool,
    degraded_enrollment: Option<Arc<crate::enrollment::LogoutReceipt>>,
    registration_session: std::sync::Mutex<Option<(u64, [u8; 16])>>,
    login_authorization: std::sync::Mutex<Option<LoginSlotAuthorization>>,
    pending_revocation: std::sync::Mutex<Option<u64>>,
    /// Owns the extism `Plugin` on a dedicated `std::thread`. All guest
    /// calls dispatch through `worker.call_json*` rather than locking a
    /// shared Plugin in tokio land — that pattern blocked tokio workers
    /// for the full duration of long calls (Argon2 unlock = 30-60s).
    /// The worker also drains `host_watch` events and applies per-provider
    /// Landlock at thread startup.
    worker: Arc<crate::sandbox::wasm_worker::WasmWorker>,
    /// Capabilities queried once from the guest at construction time.
    /// Leaked so we can return `&'static [Capability]` from the trait.
    capabilities: &'static [Capability],
    /// Attribute descriptors queried once from the guest at construction time.
    /// Leaked so we can return `&'static [AttributeDescriptor]` from the trait.
    attribute_descriptors: &'static [AttributeDescriptor],
    /// Auth fields queried once at construction time. Leaked to satisfy the
    /// `&'static` return.
    auth_fields: &'static [AuthField],
    /// Registration info queried once at construction time. Leaked to satisfy
    /// the `&'static` return.
    registration_info: Option<RegistrationInfo>,
    /// Readiness probes queried once from the guest after init.
    readiness_probes: Vec<crate::protocol::ReadinessProbe>,
    callbacks: Arc<std::sync::RwLock<ProviderCallbacks>>,
    /// Cached timestamp of the last successful sync.
    last_sync_time: std::sync::Mutex<Option<chrono::DateTime<chrono::Utc>>>,
    /// Cache encryption key — derived from password + machine_key + provider_id
    /// during unlock.  Held in memory while unlocked so that sync() can update
    /// the cache without needing the password again.  Zeroized on lock().
    cache_key: std::sync::Mutex<Option<crate::cache::CacheKey>>,
    /// Data-quality flag: true when in-memory data has not been confirmed
    /// against the remote.  See [`ProviderStatus::cached`] for semantics.
    cached: std::sync::atomic::AtomicBool,
    /// Timestamp of the last successful cache write-back to disk.
    last_cache_write: std::sync::Mutex<Option<std::time::SystemTime>>,
    /// Serialize unlock/restore and sync through export so the exported snapshot
    /// belongs to the online operation that confirmed it.
    cache_operation: tokio::sync::Mutex<()>,
    primary_unlock_is_local: bool,
    /// Live sources retain ownership even when the current guest cannot enroll.
    live_source: bool,
    /// A successful key-file-only unlock rules out enrollment until a
    /// password-protected database is opened at this path again.
    key_file_only: std::sync::atomic::AtomicBool,
    /// Handle to the real-time notifications background task.
    /// Present when the provider is unlocked and declares `Capability::Notifications`.
    /// Dropped on lock (cancels the WebSocket connection).
    notifications_handle: std::sync::Mutex<Option<crate::notifications::NotificationsHandle>>,
}

#[derive(Clone, Copy)]
struct SlotVersion {
    revision: u64,
    tag: [u8; 32],
}

enum RegisteredTokenAuth {
    Online([u8; 16]),
    RemoteUnavailable {
        salt: [u8; 16],
        error: ProviderError,
    },
}

/// Discard the guest session and notify consumers if an unlock or live
/// reload fails or is cancelled.
struct SessionGuard<'a> {
    provider: &'a WasmProvider,
    done: bool,
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.provider.stop_notifications();
            *self
                .provider
                .cache_key
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            self.provider.worker.invalidate();
            self.provider.publish_locked();
        }
    }
}

struct LoginSlotAuthorization {
    token: u128,
    action: LoginPasswordSlotAction,
    generation: u64,
    revision: u64,
    epoch: u128,
    authenticated_at: Instant,
}

impl std::fmt::Debug for WasmProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmProvider")
            .field("id", &self.config.id)
            .field("name", &self.config.name)
            .field("wasm_path", &self.config.wasm_path)
            .finish()
    }
}

impl WasmProvider {
    /// Create a new `WasmProvider` from config.
    ///
    /// Loads the WASM module, creates the Extism plugin, calls the guest
    /// `init` function, and eagerly queries `capabilities`,
    /// `attribute_descriptors`, `auth_fields`, and `registration_info`.
    ///
    /// The static-lifetime slices are created via `Box::leak`; this is
    /// acceptable because providers live for the process lifetime.
    pub fn new(config: WasmProviderConfig) -> Result<Self, ProviderError> {
        Self::build(config, None)
    }

    pub fn new_for_config(
        config: WasmProviderConfig,
        path: &std::path::Path,
        entry: &rosec_core::config::ProviderEntry,
    ) -> Result<Self, ProviderError> {
        Self::build(config, Some((path, entry)))
    }

    fn build(
        mut config: WasmProviderConfig,
        scope: Option<(&std::path::Path, &rosec_core::config::ProviderEntry)>,
    ) -> Result<Self, ProviderError> {
        if config.id.starts_with("scoped:") {
            return Err(ProviderError::InvalidInput("Invalid provider ID".into()));
        }
        for host in &config.allowed_hosts {
            if host.trim() == "*" {
                warn!(
                    provider = %config.id,
                    wasm = %config.wasm_path,
                    "WASM plugin has unrestricted network access (allowed_hosts contains '*'). \
                     Consider restricting to specific hosts for security.",
                );
                break;
            }
        }

        let login_binding = scope.and_then(|_| crate::login_slot_policy::binding(&config));
        if config.kind == "bitwarden-sm" {
            config.offline_cache &= login_binding.is_some()
                && scope.is_some_and(|(_, entry)| entry.offline_cache_enabled());
        }
        // The worker initializes the guest with this policy on startup and after each recreation.
        let (worker, init) = crate::sandbox::wasm_worker::WasmWorker::spawn(config.clone())?;

        debug!(
            provider = %config.id,
            caps = ?init.capabilities,
            attrs = init.attribute_descriptors.len(),
            auth = init.auth_fields.len(),
            reg = init.registration_info.is_some(),
            probes = init.readiness_probes.len(),
            "WASM provider initialised",
        );

        let primary_unlock_is_local = config.allowed_hosts.is_empty()
            && init.readiness_probes.is_empty()
            && !init.capabilities.contains(&Capability::Notifications);
        // Only a local guest with a known credential format and source binding
        // may reopen live data. Remote enrollment wraps a snapshot key instead.
        let live_source = crate::login_slot_policy::uses_live_credential(&config.kind);
        let callbacks = Arc::new(std::sync::RwLock::new(ProviderCallbacks::default()));
        if live_source {
            worker.observe_watch_locks(&callbacks);
        }
        let live_credential =
            live_source && primary_unlock_is_local && init.supports_unlock_credential_abi;
        let mut capabilities = init.capabilities;
        // SM keeps its scoped machine-token registration when caching is disabled.
        let (enrollment, degraded_enrollment) = match (scope, login_binding) {
            (Some((path, entry)), Some(binding))
                if live_source
                    || (init.supports_cache_abi
                        && (config.kind == "bitwarden-sm"
                            || capabilities.contains(&Capability::OfflineCache))) =>
            {
                use crate::enrollment::EnrollmentState;
                match EnrollmentState::open(path, entry, binding) {
                    Ok(EnrollmentState::Ready(owner)) => (Some(Arc::new(owner)), None),
                    Ok(EnrollmentState::OnlineOnly(receipt)) => (None, Some(Arc::new(receipt))),
                    Err(error) if live_source => {
                        warn!(provider = %config.id, %error, "login-password enrollment unavailable");
                        (None, None)
                    }
                    Err(error) => return Err(ProviderError::Other(error.into())),
                }
            }
            _ => (None, None),
        };

        let enrollment_unavailable = enrollment.is_none()
            && (live_source
                || login_binding.is_some()
                || scope
                    .is_some_and(|(_, entry)| crate::login_slot_policy::has_cache_policy(entry)));
        if config.kind == "bitwarden-sm" && enrollment.is_none() {
            capabilities.retain(|capability| *capability != Capability::OfflineCache);
        }
        if enrollment.is_some()
            && (live_credential
                || (!live_source
                    && config.offline_cache
                    && capabilities.contains(&Capability::OfflineCache)))
        {
            capabilities.push(Capability::LoginPassword);
        }

        Ok(Self {
            user_facing_errors: init.user_facing_errors,
            config,
            enrollment,
            enrollment_unavailable,
            degraded_enrollment,
            registration_session: std::sync::Mutex::new(None),
            login_authorization: std::sync::Mutex::new(None),
            pending_revocation: std::sync::Mutex::new(None),
            worker: Arc::new(worker),
            capabilities: Box::leak(capabilities.into_boxed_slice()),
            attribute_descriptors: init.attribute_descriptors,
            auth_fields: init.auth_fields,
            registration_info: init.registration_info,
            readiness_probes: init.readiness_probes,
            callbacks,
            last_sync_time: std::sync::Mutex::new(None),
            cache_key: std::sync::Mutex::new(None),
            cached: std::sync::atomic::AtomicBool::new(false),
            last_cache_write: std::sync::Mutex::new(None),
            cache_operation: tokio::sync::Mutex::new(()),
            primary_unlock_is_local,
            live_source,
            key_file_only: std::sync::atomic::AtomicBool::new(false),
            notifications_handle: std::sync::Mutex::new(None),
        })
    }

    fn guest_error(&self, message: Option<String>, kind: Option<ErrorKind>) -> ProviderError {
        if self.user_facing_errors {
            map_public_guest_error(message, kind)
        } else {
            map_guest_error(message, kind)
        }
    }

    /// Evaluate all readiness probes before attempting unlock.
    ///
    /// Each probe is checked against the manifest's `allowed_hosts` and
    /// executed natively (no WASM involvement).  Uses exponential backoff
    /// if any probe fails (unless `quick` mode is requested).
    ///
    /// When `quick` is `true`, a single probe attempt is made with a
    /// reduced timeout (2 s).  This is used for providers with an offline
    /// cache — there is no point retrying for ~100 s when we will fall
    /// back to cached data anyway — and for background sync operations.
    ///
    /// **Timeout enforcement:** `ureq`'s `timeout_global` does not
    /// reliably interrupt a hung TCP connect (it depends on OS-level
    /// socket timeouts, which can be 60-120 s on Linux).  To guarantee
    /// the timeout, each probe is run inside `spawn_blocking` wrapped
    /// with `tokio::time::timeout`.
    ///
    /// Returns `Ok(())` when all probes pass, or `Err` if attempts are
    /// exhausted.
    async fn wait_for_readiness(&self, quick: bool) -> Result<(), ProviderError> {
        if self.readiness_probes.is_empty() {
            return Ok(());
        }

        let max_attempts: u32 = if quick { 1 } else { 8 };
        // In quick mode, enforce a hard 3 s wall-clock ceiling per probe.
        // In normal mode, let the guest-declared timeout (clamped to 30 s
        // by MAX_PROBE_TIMEOUT_SECS) govern.
        let hard_timeout: Duration = if quick {
            Duration::from_secs(3)
        } else {
            Duration::from_secs(MAX_PROBE_TIMEOUT_SECS + 1)
        };
        let probe_timeout_override: Option<Duration> = if quick {
            Some(Duration::from_secs(2))
        } else {
            None
        };
        let initial_delay = Duration::from_millis(500);
        let max_delay = Duration::from_secs(30);
        let mut delay = initial_delay;

        let allowed_hosts: Vec<String> = self.config.allowed_hosts.clone();

        let mut last_failure = String::new();
        for attempt in 1..=max_attempts {
            let mut all_ready = true;

            for probe in &self.readiness_probes {
                let probe = probe.clone();
                let hosts = allowed_hosts.clone();
                let tls_mode = self.config.tls_mode_probe.clone();
                let result = tokio::time::timeout(
                    hard_timeout,
                    tokio::task::spawn_blocking(move || {
                        evaluate_probe(&probe, &hosts, probe_timeout_override, &tls_mode)
                    }),
                )
                .await;

                match result {
                    Ok(Ok(Ok(()))) => {}
                    Ok(Ok(Err(reason))) => {
                        all_ready = false;
                        last_failure = reason;
                        break;
                    }
                    Ok(Err(join_err)) => {
                        all_ready = false;
                        last_failure = format!("probe task panicked: {join_err}");
                        break;
                    }
                    Err(_elapsed) => {
                        all_ready = false;
                        last_failure = format!("probe timed out after {}s", hard_timeout.as_secs());
                        break;
                    }
                }
            }

            if all_ready {
                if attempt > 1 {
                    debug!(
                        provider = %self.config.id,
                        attempt,
                        "all readiness probes passed",
                    );
                }
                return Ok(());
            }

            if attempt == max_attempts {
                break;
            }

            debug!(
                provider = %self.config.id,
                attempt,
                delay_ms = delay.as_millis() as u64,
                reason = %last_failure,
                "readiness probe failed, backing off",
            );

            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(max_delay);
        }

        Err(ProviderError::Unavailable(format!(
            "readiness probes not satisfied after {max_attempts} attempt{}: {last_failure}",
            if max_attempts == 1 { "" } else { "s" },
        )))
    }

    fn live_receipt(&self) -> Option<&crate::enrollment::LogoutReceipt> {
        if !self.live_source {
            return None;
        }
        self.degraded_enrollment
            .as_deref()
            .or_else(|| self.enrollment.as_ref()?.live_fallback())
    }

    fn unlock_owner_guard(
        &self,
        revision: Option<u64>,
        slot_tag: Option<[u8; 32]>,
    ) -> Result<Option<std::fs::File>, ProviderError> {
        let Some(owner) = &self.enrollment else {
            return self
                .degraded_enrollment
                .as_ref()
                .map(|receipt| receipt.current_guard())
                .transpose();
        };
        if revision.is_none()
            && slot_tag.is_none()
            && let Some(receipt) = self.live_receipt()
        {
            return receipt.current_guard().map(Some);
        }
        let guard = owner.current_guard()?;
        if let Some(revision) = revision {
            owner.check_revision(revision)?;
        }
        if let Some(tag) = slot_tag {
            self.require_active_login_slot(tag)?;
        }
        Ok(Some(guard))
    }

    fn restore_owner_guard(
        &self,
        revision: Option<u64>,
        slot_tag: Option<[u8; 32]>,
    ) -> Result<Option<std::fs::File>, ProviderError> {
        let guard = self.unlock_owner_guard(revision, slot_tag)?;
        if let Some(owner) = &self.enrollment {
            owner.require_snapshot_access()?;
        }
        Ok(guard)
    }

    async fn unlock_from_cache(
        &self,
        generation: u64,
        local_key: Option<(crate::cache::CacheKey, SlotVersion)>,
    ) -> Result<(), ProviderError> {
        use crate::protocol::RestoreCacheRequest;

        self.worker.check_generation(generation)?;
        let (key, version) = local_key.unzip();
        let revision = match version {
            Some(slot) => Some(slot.revision),
            None => self
                .enrollment
                .as_ref()
                .map(|owner| owner.revision())
                .transpose()?,
        };
        if self.token_registration().is_some() {
            self.registration_session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
        }
        let (request, cache_time) = {
            let guard = self.cache_key.lock().unwrap_or_else(|e| e.into_inner());
            let cache_key = key.as_ref().or(guard.as_ref()).ok_or_else(|| {
                ProviderError::Other(anyhow::anyhow!(
                    "cache key not derived — cannot attempt offline unlock"
                ))
            })?;
            let (plaintext, cache_time) = crate::cache::read_cache_file(
                self.cache_id(),
                cache_key,
                self.config.cache.max_age(),
            )
            .map_err(|error| match error {
                // A verified password wrapper already authenticated the entered password.
                ProviderError::AuthFailed if version.is_some() => {
                    ProviderError::Unavailable("Offline snapshot integrity check failed".into())
                }
                other => other,
            })?
            .ok_or_else(|| {
                if version.is_some() {
                    ProviderError::NotFound
                } else {
                    ProviderError::Unavailable("no offline cache available".into())
                }
            })?;
            let blob = std::str::from_utf8(plaintext.as_slice()).map_err(|e| {
                ProviderError::Other(anyhow::anyhow!("cache blob is not valid UTF-8: {e}"))
            })?;
            // The worker can discard a queued request before calling the guest.
            let request = RestoreCacheRequest {
                retain_until_epoch_secs: self.proton_cache_deadline(cache_time),
                blob_b64: Zeroizing::new(blob.to_owned()),
            };
            (request, cache_time)
        };

        let tag = version.map(|v| v.tag);
        let owner_guard = self.restore_owner_guard(revision, tag)?;
        let resp: SimpleResponse = self
            .worker
            .call_for_generation(generation, move |plugin| {
                let _guard = owner_guard;
                call_guest_json_sensitive(plugin, "restore_cache", &request)
            })
            .await?;

        if !resp.ok {
            let error =
                map_unlock_guest_error(self.user_facing_errors, resp.error, resp.error_kind);
            // Once the wrapper opens, a guest rejection is a restore error rather
            // than evidence that primary authentication should receive the password.
            if version.is_some()
                && matches!(
                    error.kind(),
                    ProviderError::AuthFailed | ProviderError::NotFound
                )
            {
                let rejected =
                    ProviderError::Unavailable("The provider rejected its local snapshot".into());
                return Err(match error.detail() {
                    Some(message) => rejected.with_detail(message),
                    None => rejected,
                });
            }
            return Err(error);
        }

        let mut cache_key = self.cache_key.lock().unwrap_or_else(|e| e.into_inner());

        let publish = || {
            if let Some(key) = key {
                *cache_key = Some(key);
            }
            drop(cache_key);

            self.cached
                .store(true, std::sync::atomic::Ordering::Relaxed);
            if let Ok(mut last_sync) = self.last_sync_time.lock() {
                *last_sync = Some(chrono::DateTime::<chrono::Utc>::from(cache_time));
            }
            self.fire_callback(|callbacks| {
                if let Some(callback) = &callbacks.on_unlocked {
                    callback();
                }
            });
            Ok(())
        };
        let result = self.worker.commit_for_generation(generation, || {
            let _owner = self.restore_owner_guard(revision, tag)?;
            publish()
        });
        if result.is_err() {
            self.worker.invalidate();
        }
        result
    }

    /// Export the guest's cache blob and persist it to disk.
    ///
    /// Best-effort: logs warnings on failure but does not propagate errors
    /// (cache is a nice-to-have, not a hard requirement for the unlock/sync
    /// path to succeed).
    async fn try_export_cache(
        &self,
        generation: u64,
        confirmed_at: SystemTime,
        revision: Option<SnapshotRevision<'_>>,
    ) -> Option<()> {
        use crate::protocol::ExportCacheResponse;

        let resp: Option<ExportCacheResponse> = match self
            .worker
            .call_for_generation(generation, |plugin| {
                if !plugin.function_exists("export_cache") {
                    return (
                        Ok::<Option<ExportCacheResponse>, ProviderError>(None),
                        CallOutcome::Clean,
                    );
                }
                let (result, outcome) =
                    call_guest_json_no_input::<ExportCacheResponse>(plugin, "export_cache");
                (result.map(Some), outcome)
            })
            .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    provider = %self.config.id,
                    "export_cache call failed: {e}"
                );
                return None;
            }
        };

        let resp = resp?;

        if !resp.ok {
            warn!(
                provider = %self.config.id,
                error = ?resp.error,
                "guest export_cache returned error"
            );
            return None;
        }

        let Some(blob_b64) = resp.blob_b64 else {
            warn!(
                provider = %self.config.id,
                "guest export_cache returned ok but no blob"
            );
            return None;
        };

        let cache_key_guard = self.cache_key.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cache_key) = cache_key_guard.as_ref() else {
            debug!(
                provider = %self.config.id,
                "no cache key — skipping cache write"
            );
            return None;
        };

        if self.worker.check_generation(generation).is_err() {
            return None;
        }
        // The authenticated timestamp advances even for byte-identical exports.
        let publish = || {
            crate::cache::write_store_file_at(
                self.cache_id(),
                cache_key,
                blob_b64.as_bytes(),
                crate::cache::StoreKind::Vault,
                confirmed_at,
            )
        };
        let result = match &self.enrollment {
            Some(owner) => owner.publish_snapshot(
                crate::cache::login_slot::key_id(cache_key),
                revision?,
                publish,
            ),
            None => publish(),
        };
        match result {
            Ok(write_time) => {
                *self
                    .last_cache_write
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(write_time);
                Some(())
            }
            Err(e) => {
                warn!(
                    provider = %self.config.id,
                    "failed to write cache file: {e}"
                );
                None
            }
        }
    }
}

impl WasmProvider {
    /// Whether offline caching is both supported by the guest and enabled by
    /// the host configuration.
    ///
    /// The guest declares `Capability::OfflineCache` to signal it *supports*
    /// caching.  The host config `offline_cache` field (per-provider, default
    /// `true`) is the user-facing gate.  Both must be true for any cache
    /// operation (export, import, offline unlock fallback) to proceed.
    fn offline_cache_enabled(&self) -> bool {
        !self.live_source
            && self.degraded_enrollment.is_none()
            && self.config.offline_cache
            && self.capabilities.contains(&Capability::OfflineCache)
            && !self.cache_cleanup_pending()
    }

    /// A deadline is computed only from an authenticated snapshot or successful
    /// online sync. Retrying an outage must never renew local read access.
    fn proton_cache_deadline(&self, confirmed_at: SystemTime) -> Option<u64> {
        if self.config.kind != "protonpass" || !self.offline_cache_enabled() {
            return None;
        }
        let age = self.config.cache.max_age();
        if age.is_zero() {
            return Some(u64::MAX);
        }
        Some(
            confirmed_at
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_secs()
                .saturating_add(age.as_secs()),
        )
    }

    fn cache_cleanup_pending(&self) -> bool {
        self.enrollment.as_ref().is_some_and(|owner| {
            owner.cache_cleanup_pending && owner.require_cache_enabled().is_err()
        })
    }

    async fn begin_cache_operation(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        if self.offline_cache_enabled() || self.live_source {
            Some(self.cache_operation.lock().await)
        } else {
            None
        }
    }

    /// Fire a provider callback if one is registered.
    ///
    /// Silently does nothing if the callbacks lock is poisoned or the
    /// specific callback is `None`.
    fn fire_callback(&self, f: impl FnOnce(&ProviderCallbacks)) {
        if let Ok(cbs) = self.callbacks.read() {
            f(&cbs);
        }
    }

    fn publish_locked(&self) {
        self.cached
            .store(false, std::sync::atomic::Ordering::Relaxed);
        self.fire_callback(|callbacks| {
            if let Some(callback) = &callbacks.on_locked {
                callback();
            }
        });
    }

    fn publish_proton_locked(&self) {
        *self.cache_key.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.registration_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.publish_locked();
    }

    fn mark_sync_failed(&self) {
        if !self.live_source {
            self.cached
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.fire_callback(|cbs| {
            if let Some(cb) = &cbs.on_sync_failed {
                cb();
            }
        });
    }

    /// Start or restart the notifications background task.
    ///
    /// Drops any existing handle (cancelling the old connection), then spawns
    /// a new task that calls `get_notification_config` on the guest, connects
    /// the WebSocket, and forwards frames via `parse_notification`.
    ///
    /// No-op if the provider doesn't declare `Capability::Notifications`.
    fn start_notifications(&self) {
        if !self.capabilities().contains(&Capability::Notifications) {
            return;
        }

        // Drop existing handle first (cancels old connection).
        *self
            .notifications_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;

        let on_sync_nudge = self
            .callbacks
            .read()
            .ok()
            .and_then(|cbs| cbs.on_remote_sync_nudge.clone());
        let on_lock_nudge = self
            .callbacks
            .read()
            .ok()
            .and_then(|cbs| cbs.on_remote_lock_nudge.clone());

        let config = crate::notifications::NotificationsConfig {
            provider_id: self.config.id.clone(),
            worker: Arc::clone(&self.worker),
            readiness_probes: self.readiness_probes.clone(),
            allowed_hosts: self.config.allowed_hosts.clone(),
            tls_mode_probe: self.config.tls_mode_probe.clone(),
            on_sync_nudge,
            on_lock_nudge,
        };

        let handle = crate::notifications::start(config);
        *self
            .notifications_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(handle);
    }

    /// Stop the notifications background task (if running).
    fn stop_notifications(&self) {
        *self
            .notifications_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Ask the guest for its auth-only persistence policy. No vault cache is read.
    async fn prepare_auth_cache(
        &self,
        password: &str,
        generation: u64,
    ) -> Result<(Option<AuthCacheContext>, Option<Zeroizing<String>>), ProviderError> {
        use crate::protocol::AuthCachePolicy;
        if self.degraded_enrollment.is_some() {
            return Ok((None, None));
        }
        let policy: Option<AuthCachePolicy> = self
            .worker
            .call_for_generation(generation, |plugin| {
                if !plugin.function_exists("auth_cache_policy")
                    || !plugin.function_exists("export_auth_state")
                {
                    return (Ok(None), CallOutcome::Clean);
                }
                let (result, outcome) =
                    call_guest_json_no_input::<AuthCachePolicy>(plugin, "auth_cache_policy");
                (result.map(Some), outcome)
            })
            .await?;
        let Some(policy) = policy else {
            return Ok((None, None));
        };
        let max_age_secs = policy.max_age_secs.min(crate::auth_cache::MAX_AGE_SECS);
        let id = self.storage_id().to_owned();
        if max_age_secs == 0 {
            let legacy = (self.config.kind == "bitwarden-pm" && self.config.id != id)
                .then(|| self.config.id.clone());
            tokio::task::spawn_blocking(move || {
                crate::auth_cache::clear(&id)?;
                if let Some(legacy) = legacy {
                    crate::auth_cache::clear_legacy(&legacy)?;
                }
                Ok::<(), ProviderError>(())
            })
            .await
            .map_err(|_| ProviderError::Unavailable("Auth cache cleanup failed".into()))??;
            return Ok((None, None));
        }
        let password = Zeroizing::new(password.to_owned());
        let result = tokio::task::spawn_blocking(move || {
            let machine = rosec_core::machine_key::load_or_create().map_err(|_| {
                ProviderError::Unavailable("Cannot load auth cache machine key".into())
            })?;
            let key = crate::auth_cache::derive_key(&machine, &password, &id)?;
            // A wrong password, corrupt record or absent record provides no
            // authority to delete an existing credential on a failed login.
            let (authenticated, state) =
                crate::auth_cache::load_for_unlock(&id, &key, max_age_secs)
                    .unwrap_or((false, None));
            Ok::<_, ProviderError>((
                Some(AuthCacheContext {
                    key,
                    authenticated,
                    max_age_secs,
                }),
                state,
            ))
        })
        .await
        .map_err(|_| ProviderError::Unavailable("Auth cache loading failed".into()))??;
        self.worker.check_generation(generation)?;
        Ok(result)
    }

    /// Persist auth state even on a 2FA challenge, so rejected tokens are removed.
    async fn persist_auth_cache(
        &self,
        context: AuthCacheContext,
        login_ok: bool,
        generation: u64,
    ) -> Result<(), ProviderError> {
        use crate::protocol::ExportAuthStateResponse;
        let state: ExportAuthStateResponse = self
            .worker
            .call_for_generation(generation, |plugin| {
                call_guest_json_no_input(plugin, "export_auth_state")
            })
            .await?;
        self.worker.check_generation(generation)?;
        let id = self.storage_id().to_owned();
        tokio::task::spawn_blocking(move || {
            crate::auth_cache::apply_update(
                &id,
                &context.key,
                &state,
                context.max_age_secs,
                login_ok,
                context.authenticated,
            )
        })
        .await
        .map_err(|_| ProviderError::Unavailable("Auth cache saving failed".into()))??;
        self.worker.check_generation(generation)
    }

    /// Derive the cache key from `password` + machine key + provider ID and
    /// store it in `self.cache_key`.
    ///
    /// Best-effort: logs a warning on failure (machine key missing, Argon2 error)
    /// but does not propagate — callers that need the key (e.g.
    /// `unlock_from_cache`) will detect `None` and return a proper error.
    async fn derive_and_store_cache_key(
        &self,
        password: &str,
        generation: u64,
        registration: Option<[u8; 16]>,
    ) {
        let password = Zeroizing::new(password.to_owned());
        let id = match registration {
            Some(salt) => format!(
                "{}:registration:{:032x}",
                self.cache_id(),
                u128::from_be_bytes(salt)
            ),
            None => self.cache_id().to_owned(),
        };
        let key = tokio::task::spawn_blocking(move || {
            let machine_key = rosec_core::machine_key::load_or_create()
                .map_err(|_| ProviderError::Unavailable("Cannot load cache machine key".into()))?;
            crate::cache::derive_cache_key(&machine_key, &password, &id)
        })
        .await;
        let mut guard = self.cache_key.lock().unwrap_or_else(|e| e.into_inner());
        if self.worker.check_generation(generation).is_ok() {
            *guard = match key {
                Ok(Ok(key)) => Some(key),
                _ => {
                    warn!(provider = %self.config.id, "cache key derivation failed");
                    None
                }
            };
        }
    }
}

impl WasmProvider {
    fn read_login_slot(
        &self,
    ) -> Result<Option<crate::cache::login_slot::LoginSlot>, ProviderError> {
        // Inventory and removal of an existing slot must still work when a
        // change to the live file makes it ineligible for new enrollment.
        let owner = self.slot_owner()?;
        owner.login_slot(&owner.binding)
    }

    pub(crate) fn cache_id(&self) -> &str {
        self.enrollment
            .as_ref()
            .map_or(&self.config.id, |e| e.cache_id.as_str())
    }

    fn token_registration(&self) -> Option<(&crate::enrollment::Enrollment, &'static str)> {
        let field = crate::login_slot_policy::registration_field(&self.config.kind)?;
        Some((self.enrollment.as_deref()?, field))
    }

    fn storage_id(&self) -> &str {
        self.enrollment
            .as_ref()
            .map_or(&self.config.id, |e| e.storage_id.as_str())
    }

    fn slot_owner(&self) -> Result<&crate::enrollment::Enrollment, ProviderError> {
        self.enrollment
            .as_deref()
            .ok_or(ProviderError::NotSupported)
    }

    fn active_login_binding(&self) -> Result<[u8; 32], ProviderError> {
        self.enrollment
            .as_ref()
            .map(|e| e.binding)
            .filter(|_| self.capabilities().contains(&Capability::LoginPassword))
            .ok_or(ProviderError::NotSupported)
    }

    fn load_active_login_slot(
        &self,
    ) -> Result<(crate::cache::login_slot::LoginSlot, u128), ProviderError> {
        if !self.live_source {
            self.slot_owner()?.require_snapshot_access()?;
        }
        let slot = self.read_login_slot()?.ok_or(ProviderError::NotFound)?;
        let epoch = self.require_active_login_slot(slot.tag)?;
        Ok((slot, epoch))
    }

    fn require_active_login_slot(&self, tag: [u8; 32]) -> Result<u128, ProviderError> {
        if self
            .pending_revocation
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return Err(ProviderError::Locked);
        }
        crate::cache::login_slot::require_confirmed_slot(self.storage_id())?;
        self.slot_owner()?.require_active(tag)
    }

    fn suspend_login_slot(&self) -> Result<Option<u64>, ProviderError> {
        let generation = self.worker.invalidate_for_remote_logout(|generation| {
            *self
                .pending_revocation
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(generation);
        });
        // A queued restore may hold the enrollment lock until the worker discards it.
        let result = self.persist_login_revocation();
        if result.is_ok() {
            let mut pending = self
                .pending_revocation
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *pending == Some(generation) {
                *pending = None;
            }
        }
        result
    }

    fn persist_login_revocation(&self) -> Result<Option<u64>, ProviderError> {
        if let Some(owner) = &self.enrollment {
            return owner.revoke();
        }
        if let Some(receipt) = &self.degraded_enrollment {
            rosec_core::LogoutEnrollment::revoke_local_unlock(receipt.as_ref())?;
        }
        Ok(None)
    }

    fn clean_revoked_slot(&self, revision: u64) {
        if let Err(error) = self
            .slot_owner()
            .and_then(|owner| owner.cleanup_revoked(revision))
        {
            warn!(provider = %self.config.id, %error, "revoked slot cleanup deferred");
        }
    }

    fn consume_login_authorization(
        &self,
        token: u128,
        action: LoginPasswordSlotAction,
    ) -> Result<(u64, u64, u128), ProviderError> {
        let mut pending = self
            .login_authorization
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let authorization = pending
            .as_ref()
            .filter(|auth| {
                auth.token == token
                    && auth.action == action
                    && auth.authenticated_at.elapsed() <= Duration::from_secs(300)
            })
            .ok_or(ProviderError::AuthFailed)?;
        let generation = authorization.generation;
        self.worker.check_generation(generation)?;
        let revision = authorization.revision;
        let epoch = authorization.epoch;
        *pending = None;
        Ok((generation, revision, epoch))
    }

    fn live_unlock_credential(plugin: &mut Plugin) -> GuestCallResult<Zeroizing<[u8; 32]>> {
        let (result, outcome) = call_guest_json_no_input::<Option<Zeroizing<[u8; 32]>>>(
            plugin,
            "export_unlock_credential_v1",
        );
        let credential = result.and_then(|credential| {
            credential.ok_or_else(|| {
                ProviderError::InvalidInput("This database has no password factor to enroll".into())
            })
        });
        (credential, outcome)
    }

    async fn unlock_impl(
        &self,
        input: UnlockInput,
        generation: u64,
        slot: Option<(LoginPasswordSlotAction, &mut u64)>,
    ) -> Result<(), ProviderError> {
        let slot_action = slot.as_ref().map(|(action, _)| *action);
        self.worker.check_generation(generation)?;
        self.login_authorization
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let mut guard = SessionGuard {
            provider: self,
            done: false,
        };
        let password = match &input {
            UnlockInput::Password(password)
            | UnlockInput::WithRegistration { password, .. }
            | UnlockInput::WithAuth { password, .. } => password,
        };
        let offline_cache = self.offline_cache_enabled();

        let token_registration = self.token_registration();
        let _registration_guard = token_registration
            .map(|(owner, _)| owner.sync_guard())
            .transpose()?;
        if token_registration.is_some() {
            self.registration_session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
        }
        if let Err(probe_error) = self.wait_for_readiness(offline_cache).await {
            if !offline_cache || slot_action.is_some() || !matches!(input, UnlockInput::Password(_))
            {
                return Err(probe_error);
            }
            info!(provider = %self.config.id, "readiness probes failed, attempting offline cache fallback: {probe_error}");
            let salt = token_registration
                .map(|(owner, _)| {
                    owner
                        .registration()?
                        .map(|r| r.salt)
                        .ok_or(ProviderError::RegistrationRequired)
                })
                .transpose()?;
            let result = self
                .restore_after_remote_failure(password, generation, salt, probe_error)
                .await;
            guard.done = result.is_ok();
            return result;
        }

        let mut revision = if slot.is_none()
            && let Some(receipt) = self.live_receipt()
        {
            receipt.current_guard()?;
            None
        } else {
            self.enrollment
                .as_ref()
                .map(|owner| owner.revision())
                .transpose()?
        };
        let mut authenticated_revision = slot.map(|(_, revision)| revision).or(revision.as_mut());
        let (confirmed_at, registration) = if let Some((owner, field)) = token_registration {
            let expected = authenticated_revision
                .as_deref_mut()
                .ok_or(ProviderError::Locked)?;
            let salt = match self
                .authenticate_registered_token(owner, field, &input, password, generation, expected)
                .await?
            {
                RegisteredTokenAuth::Online(salt) => salt,
                RegisteredTokenAuth::RemoteUnavailable { salt, error } => {
                    if self.config.kind != "bitwarden-sm"
                        || !offline_cache
                        || slot_action.is_some()
                        || !matches!(input, UnlockInput::Password(_))
                    {
                        return Err(error);
                    }
                    let result = self
                        .restore_after_remote_failure(password, generation, Some(salt), error)
                        .await;
                    guard.done = result.is_ok();
                    return result;
                }
            };
            *self
                .registration_session
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((generation, salt));
            (SystemTime::now(), Some(salt))
        } else {
            match self
                .authenticate_online(&input, password, generation, slot_action)
                .await
            {
                Ok(time) => (time, None),
                Err(error) if matches!(error.kind(), ProviderError::TwoFactorRequired { .. }) => {
                    guard.done = true;
                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        };
        if self.live_source {
            // KeePassXC treats an empty password as absence of that factor.
            // Learn this only from successful authentication, never a failed attempt.
            self.key_file_only
                .store(password.is_empty(), std::sync::atomic::Ordering::Relaxed);
        }
        if self.live_source && slot_action == Some(LoginPasswordSlotAction::Enroll) {
            // Check eligibility before the PAM prompt. The worker discards the
            // component here and exports it again only when wrapping the slot.
            self.worker
                .call_for_generation(generation, |plugin| {
                    let (credential, outcome) = Self::live_unlock_credential(plugin);
                    (credential.map(drop), outcome)
                })
                .await?;
        }
        if offline_cache {
            self.derive_and_store_cache_key(password, generation, registration)
                .await;
            let exported = if slot_action == Some(LoginPasswordSlotAction::Remove) {
                None
            } else {
                self.try_export_cache(
                    generation,
                    confirmed_at,
                    authenticated_revision
                        .as_deref_mut()
                        .map(SnapshotRevision::Authenticated),
                )
                .await
            };
            if slot_action == Some(LoginPasswordSlotAction::Enroll) && exported.is_none() {
                if let Err(error) = self.lock().await {
                    warn!(provider = %self.config.id, %error, "guest lock after failed enrollment");
                    self.publish_locked();
                }
                guard.done = true;
                return Err(ProviderError::Unavailable(
                    "Could not write a fresh offline snapshot".into(),
                ));
            }
        }

        self.commit_authenticated_unlock(
            generation,
            authenticated_revision.as_deref().copied(),
            None,
            confirmed_at,
        )?;
        guard.done = true;
        Ok(())
    }

    fn commit_authenticated_unlock(
        &self,
        generation: u64,
        revision: Option<u64>,
        tag: Option<[u8; 32]>,
        confirmed_at: SystemTime,
    ) -> Result<(), ProviderError> {
        self.worker.commit_for_generation(generation, || {
            let _owner = self.unlock_owner_guard(revision, tag)?;
            self.cached
                .store(false, std::sync::atomic::Ordering::Relaxed);
            if let Ok(mut last_sync) = self.last_sync_time.lock() {
                *last_sync = Some(confirmed_at.into());
            }
            self.start_notifications();
            self.fire_callback(|callbacks| {
                if let Some(callback) = &callbacks.on_unlocked {
                    callback();
                }
            });
            Ok(())
        })
    }

    async fn restore_after_remote_failure(
        &self,
        password: &str,
        generation: u64,
        salt: Option<[u8; 16]>,
        remote_error: ProviderError,
    ) -> Result<(), ProviderError> {
        self.derive_and_store_cache_key(password, generation, salt)
            .await;
        self.unlock_from_cache(generation, None)
            .await
            .map_err(|cache_error| {
                ProviderError::Unavailable(format!(
                    "{remote_error}; offline cache also unavailable: {cache_error}"
                ))
            })
    }

    /// The caller holds the account sync guard. Only a check of the current
    /// credential can revoke enrollment; cancellation after dispatch stays fenced.
    async fn check_remote_session<T: Into<SyncResponse>>(
        &self,
        revision: Option<&mut u64>,
        dispatch: impl std::future::Future<Output = Result<Result<T, ProviderError>, ProviderError>>,
    ) -> Result<SimpleResponse, ProviderError> {
        let check = self
            .enrollment
            .as_ref()
            .map(|owner| {
                owner
                    .begin_session_check(revision)
                    .map(|check| (owner, check))
            })
            .transpose()?;
        let result = match dispatch.await {
            Ok(Ok(response)) => Ok(response.into()),
            Err(error) | Ok(Err(error @ ProviderError::NotSupported)) => Err(error),
            Ok(Err(uncertain)) => return Err(uncertain),
        };
        let rejected = result.as_ref().is_ok_and(|r| {
            !r.result.ok && matches!(r.result.error_kind, Some(ErrorKind::AuthFailed))
        });
        match check {
            Some((owner, check))
                if rejected
                    && self.config.kind == "bitwarden-pm"
                    && result.as_ref().is_ok_and(|r| r.refresh_rejected) =>
            {
                owner.finish_session_check(check, SessionCheckOutcome::RefreshRejected)?;
            }
            _ if rejected && (self.enrollment.is_some() || self.degraded_enrollment.is_some()) => {
                if let Some(revision) = self.suspend_login_slot()? {
                    self.clean_revoked_slot(revision);
                }
            }
            Some((owner, check)) => {
                let outcome = if result.as_ref().is_ok_and(|r| r.result.ok) {
                    SessionCheckOutcome::Confirmed
                } else {
                    SessionCheckOutcome::Unconfirmed
                };
                owner.finish_session_check(check, outcome)?;
            }
            None => {}
        }
        result.map(|response| response.result)
    }

    fn guest_unlock_password(&self, password: &str) -> String {
        // The SM passphrase only protects local storage. Older SM guests still
        // require the password field in the request, so send an empty string.
        if self.config.kind == "bitwarden-sm" {
            String::new()
        } else {
            password.to_owned()
        }
    }

    async fn authenticate_registered_token(
        &self,
        owner: &crate::enrollment::Enrollment,
        field: &str,
        input: &UnlockInput,
        password: &Zeroizing<String>,
        generation: u64,
        revision: &mut u64,
    ) -> Result<RegisteredTokenAuth, ProviderError> {
        owner.check_revision(*revision)?;
        let supplied = match input {
            UnlockInput::Password(_) => None,
            UnlockInput::WithRegistration {
                registration_fields,
                ..
            } => Some(
                registration_fields
                    .get(field)
                    .ok_or(ProviderError::RegistrationRequired)?,
            ),
            UnlockInput::WithAuth { auth_fields, .. } => auth_fields.get(field),
        };
        // Forced SM registration may submit the saved token, or use a new
        // password to replace it. Only a verified match can revoke the old slot.
        let current = owner
            .registration()?
            .filter(|_| supplied.is_none() || self.config.kind == "bitwarden-sm");
        let (token, existing_salt) = match (supplied, current) {
            (Some(token), None) => (token.clone(), None),
            (supplied, Some(registration)) => {
                let scope = owner.storage_id.clone();
                let pass = password.clone();
                let salt = registration.salt;
                let saved = tokio::task::spawn_blocking(move || registration.open(&scope, &pass))
                    .await
                    .map_err(login_task_error)?;
                match supplied {
                    Some(candidate) => {
                        let matches = saved.is_ok_and(|token| token == *candidate);
                        (candidate.clone(), matches.then_some(salt))
                    }
                    None => (saved.map_err(|_| ProviderError::AuthFailed)?, Some(salt)),
                }
            }
            (None, None) => {
                if !owner.legacy_import_allowed()? {
                    return Err(ProviderError::RegistrationRequired);
                }
                let legacy = self.config.id.clone();
                let pass = password.clone();
                let token =
                    tokio::task::spawn_blocking(move || crate::wasm_cred::load(&legacy, &pass))
                        .await
                        .map_err(login_task_error)?
                        .map_err(|_| ProviderError::AuthFailed)?
                        .and_then(|mut fields| fields.remove(field))
                        .ok_or(ProviderError::RegistrationRequired)?;
                (token, None)
            }
        };
        let request = UnlockRequest {
            password: self.guest_unlock_password(password),
            registration_fields: Some(HashMap::from([(field.into(), token.as_str().to_owned())])),
            auth_fields: None,
            resume_session: None,
            auth_state_b64: None,
        };
        let dispatch = self.worker.dispatch_unlock(generation, request, false);
        let response = if existing_salt.is_some() {
            self.check_remote_session(Some(revision), dispatch).await?
        } else {
            dispatch.await??
        };
        if !response.ok {
            let error = map_unlock_guest_error(
                self.user_facing_errors,
                response.error,
                response.error_kind,
            );
            if let Some(salt) = existing_salt
                && matches!(error.kind(), ProviderError::Unavailable(_))
            {
                return Ok(RegisteredTokenAuth::RemoteUnavailable { salt, error });
            }
            return Err(error);
        }
        if let Some(salt) = existing_salt
            && supplied.is_none()
        {
            self.worker.check_generation(generation)?;
            return Ok(RegisteredTokenAuth::Online(salt));
        }
        let scope = owner.storage_id.clone();
        let pass = password.clone();
        let registration = tokio::task::spawn_blocking(move || {
            crate::wasm_cred::RegisteredToken::seal(&scope, &pass, &token)
        })
        .await
        .map_err(login_task_error)?
        .map_err(ProviderError::Unavailable)?;
        let salt = registration.salt;
        *revision = self.worker.commit_for_generation(generation, || {
            owner.replace_registration(*revision, registration)
        })?;
        Ok(RegisteredTokenAuth::Online(salt))
    }

    async fn authenticate_online(
        &self,
        input: &UnlockInput,
        password: &Zeroizing<String>,
        generation: u64,
        slot_action: Option<LoginPasswordSlotAction>,
    ) -> Result<SystemTime, ProviderError> {
        let refresh_rejected = self
            .enrollment
            .as_ref()
            .filter(|_| !self.live_source)
            .map(|owner| owner.refresh_rejected())
            .transpose()?
            .unwrap_or(false);
        let (auth_cache, auth_state_b64) = self.prepare_auth_cache(password, generation).await?;
        let (registration_fields, auth_fields) = match input {
            UnlockInput::Password(_) => (None, None),
            UnlockInput::WithRegistration {
                registration_fields,
                ..
            } => (Some(fields_to_plain(registration_fields)), None),
            UnlockInput::WithAuth { auth_fields, .. } => (None, Some(fields_to_plain(auth_fields))),
        };
        let has_registration = registration_fields.is_some();
        let request = UnlockRequest {
            resume_session: None,
            auth_state_b64,
            password: self.guest_unlock_password(password),
            registration_fields,
            auth_fields,
        };
        let mut response = self
            .worker
            .dispatch_unlock(
                generation,
                request,
                slot_action.is_none() && !refresh_rejected,
            )
            .await??;
        if !response.ok
            && !has_registration
            && matches!(response.error_kind, Some(ErrorKind::RegistrationRequired))
            && let Some(retry) = self
                .retry_with_stored_registration(password, generation)
                .await?
        {
            response = retry;
        }
        let confirmed_at = SystemTime::now();
        self.worker.check_generation(generation)?;

        // Revoking local access can proceed without persisting remembered 2FA state.
        if slot_action != Some(LoginPasswordSlotAction::Remove)
            && let Some(context) = auth_cache
        {
            self.persist_auth_cache(context, response.ok, generation)
                .await?;
        }
        if !response.ok {
            return Err(match response.error_kind {
                Some(ErrorKind::TwoFactorRequired) => {
                    map_guest_2fa_error(response.two_factor_methods)
                }
                kind => map_unlock_guest_error(self.user_facing_errors, response.error, kind),
            });
        }
        if let UnlockInput::WithRegistration {
            registration_fields,
            ..
        } = input
        {
            let id = self.config.id.clone();
            let password = Zeroizing::new(password.as_str().to_owned());
            let fields = registration_fields.clone();
            let result = tokio::task::spawn_blocking(move || {
                crate::wasm_cred::save(&id, &password, &fields)
            })
            .await
            .map_err(|_| ProviderError::Unavailable("Credential saving failed".into()))?;
            if let Err(error) = result {
                self.worker.invalidate();
                return Err(ProviderError::Unavailable(format!(
                    "failed to save registration credentials: {error}"
                )));
            }
            debug!(provider = %self.config.id, "saved registration credentials");
        }
        Ok(confirmed_at)
    }

    async fn retry_with_stored_registration(
        &self,
        password: &Zeroizing<String>,
        generation: u64,
    ) -> Result<Option<SimpleResponse>, ProviderError> {
        let id = self.config.id.clone();
        let stored_password = Zeroizing::new(password.as_str().to_owned());
        let fields =
            tokio::task::spawn_blocking(move || crate::wasm_cred::load(&id, &stored_password))
                .await
                .map_err(|_| ProviderError::Unavailable("Credential loading failed".into()))?;
        let fields = match fields {
            Ok(Some(fields)) => fields,
            Ok(None) => return Ok(None),
            Err(error) => {
                // A mistyped password must not discard stored registration.
                warn!(provider = %self.config.id, "failed to decrypt stored credentials: {error}");
                return Ok(Some(SimpleResponse {
                    ok: false,
                    error: Some("wrong password".into()),
                    error_kind: Some(ErrorKind::AuthFailed),
                    two_factor_methods: None,
                }));
            }
        };
        let request = UnlockRequest {
            resume_session: None,
            auth_state_b64: None,
            password: self.guest_unlock_password(password),
            registration_fields: Some(fields_to_plain(&fields)),
            auth_fields: None,
        };
        self.worker
            .dispatch_unlock(generation, request, false)
            .await?
            .map(Some)
    }
}

fn login_machine_key() -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    rosec_core::machine_key::load_or_create()
        .map_err(|_| ProviderError::Unavailable("Cannot load cache machine key".into()))
}

fn login_task_error(_: tokio::task::JoinError) -> ProviderError {
    ProviderError::Unavailable("Local unlock key derivation failed".into())
}

#[async_trait]
impl Provider for WasmProvider {
    // Guest vaults are read-only. Login-password methods manage host cache slots.
    fn id(&self) -> &str {
        &self.config.id
    }

    fn name(&self) -> &str {
        &self.config.name
    }

    fn kind(&self) -> &str {
        &self.config.kind
    }

    fn capabilities(&self) -> &'static [Capability] {
        if self
            .key_file_only
            .load(std::sync::atomic::Ordering::Relaxed)
            || self.live_receipt().is_some()
            || self.cache_cleanup_pending()
        {
            // The host appends LoginPassword after the guest capabilities.
            return self
                .capabilities
                .strip_suffix(&[Capability::LoginPassword])
                .unwrap_or(self.capabilities);
        }
        self.capabilities
    }

    fn available_attributes(&self) -> &'static [AttributeDescriptor] {
        self.attribute_descriptors
    }

    fn auth_fields(&self) -> &'static [AuthField] {
        self.auth_fields
    }

    fn registration_info(&self) -> Option<RegistrationInfo> {
        self.registration_info
    }

    fn set_event_callbacks(&self, callbacks: ProviderCallbacks) -> Result<(), ProviderError> {
        let mut cbs = self
            .callbacks
            .write()
            .map_err(|e| ProviderError::Other(anyhow::anyhow!("callback lock poisoned: {e}")))?;
        *cbs = callbacks;
        Ok(())
    }

    fn password_field(&self) -> AuthField {
        // If the guest declared auth fields, use the first password-kind
        // field; otherwise fall back to the default.
        self.auth_fields
            .iter()
            .find(|f| f.kind == AuthFieldKind::Password)
            .copied()
            .unwrap_or(AuthField {
                id: "password",
                label: "Master Password",
                placeholder: "Enter your master password",
                required: true,
                kind: AuthFieldKind::Password,
            })
    }

    async fn status(&self) -> Result<ProviderStatus, ProviderError> {
        // Keep expiry publication ordered with local restore and recovery.
        let _operation = if self.config.kind == "protonpass" && self.offline_cache_enabled() {
            Some(self.cache_operation.lock().await)
        } else {
            None
        };
        let resp: StatusResponse = self.worker.call_json_no_input("status").await?;
        if self.config.kind == "protonpass"
            && resp.locked
            && self
                .cached
                .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            self.publish_proton_locked();
        }
        Ok(ProviderStatus {
            locked: resp.locked,
            last_sync: if self.config.kind == "protonpass" {
                self.last_synced_at().map(Into::into)
            } else {
                resp.last_sync_epoch_secs
                    .map(|s| UNIX_EPOCH + Duration::from_secs(s))
            },
            cached: self.cached.load(std::sync::atomic::Ordering::Relaxed),
            offline_cache: self.offline_cache_enabled(),
            last_cache_write: *self
                .last_cache_write
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        })
    }

    fn unlock_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.config.unlock_timeout_secs)
    }

    async fn unlock(&self, input: UnlockInput) -> Result<(), ProviderError> {
        let generation = self.worker.generation();
        let _operation = self.begin_cache_operation().await;
        self.unlock_impl(input, generation, None).await
    }

    fn login_password_slot(&self) -> Result<Option<(String, String)>, ProviderError> {
        if self.enrollment_unavailable {
            return Err(ProviderError::Locked);
        }
        let mut slot = self.read_login_slot()?.map(|slot| (slot.id, slot.label));
        // Give the remaining enrollment record a distinct management ID.
        // This can only be retired after primary authentication, never used
        // to unlock. A restored wrapper has its own random hex ID.
        if self.live_source
            && slot.is_none()
            && matches!(
                self.slot_owner()?.recovery_without_wrapper()?,
                LoginPasswordRecovery::Enrolled(_)
            )
        {
            slot = Some((
                "missing".into(),
                "Login password data missing or outdated".into(),
            ));
        }
        if self.live_source
            && slot.is_some()
            && !self.capabilities.contains(&Capability::LoginPassword)
        {
            // The same file may be reopened by an older or networked guest.
            // Its slot still exists, but this guest cannot manage or use it.
            return Err(ProviderError::Locked);
        }
        Ok(slot)
    }

    fn sign_in_context(&self) -> Option<String> {
        crate::login_slot_policy::sign_in_context(&self.config.kind, &self.config.options)
    }

    fn login_password_recovery(&self) -> Result<LoginPasswordRecovery, ProviderError> {
        if let Some((_, label)) = self.login_password_slot()? {
            return Ok(LoginPasswordRecovery::Enrolled(label));
        }
        self.slot_owner()?.recovery_without_wrapper()
    }

    fn login_password_slot_active(&self) -> Result<bool, ProviderError> {
        if self.live_source && !self.capabilities().contains(&Capability::LoginPassword) {
            return Ok(false);
        }
        match self.load_active_login_slot() {
            Ok(_) => Ok(true),
            Err(ProviderError::NotFound | ProviderError::LocalUnlockSuspended) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn primary_unlock_is_local(&self) -> bool {
        self.primary_unlock_is_local
    }

    fn has_login_password_snapshot(&self) -> bool {
        !self.live_source
            && self.capabilities().contains(&Capability::LoginPassword)
            && crate::cache::store_file_path(self.cache_id(), crate::cache::StoreKind::Vault)
                .is_ok_and(|path| path.is_file())
    }

    async fn authenticate_login_password_slot(
        &self,
        input: UnlockInput,
        action: LoginPasswordSlotAction,
    ) -> Result<u128, ProviderError> {
        // A live file can change factors. Fresh authentication can authorize
        // removal of an old slot, but only a verified component can grant enrollment.
        if !self.live_source || !self.capabilities.contains(&Capability::LoginPassword) {
            rosec_core::require(self, Capability::LoginPassword)?;
        }
        let generation = self.worker.generation();
        let _operation = self.cache_operation.lock().await;
        let (mut revision, epoch) = self.slot_owner()?.authorization()?;
        self.unlock_impl(input, generation, Some((action, &mut revision)))
            .await?;

        let mut pending = self
            .login_authorization
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.worker.check_generation(generation)?;
        let token = rand::random();
        *pending = Some(LoginSlotAuthorization {
            token,
            action,
            generation,
            revision,
            epoch,
            authenticated_at: Instant::now(),
        });
        Ok(token)
    }

    async fn enroll_login_password(
        &self,
        authorization: u128,
        password: Zeroizing<String>,
        label: String,
    ) -> Result<String, ProviderError> {
        use crate::cache::login_slot;
        let binding = self.active_login_binding()?;
        let _operation = self.cache_operation.lock().await;
        let (generation, revision, epoch) =
            self.consume_login_authorization(authorization, LoginPasswordSlotAction::Enroll)?;
        let id = format!("{:032x}", rand::random::<u128>());
        let slot_id = id.clone();
        let slot = if self.live_source {
            let credential = self
                .worker
                .call_for_generation(generation, Self::live_unlock_credential)
                .await?;
            tokio::task::spawn_blocking(move || {
                login_slot::LoginSlot::wrap_credential(
                    &binding,
                    &login_machine_key()?,
                    password.as_bytes(),
                    &credential,
                    id,
                    label,
                )
            })
            .await
            .map_err(login_task_error)??
        } else {
            let data_key = {
                let guard = self.cache_key.lock().unwrap_or_else(|e| e.into_inner());
                login_slot::copy_key(guard.as_ref().ok_or(ProviderError::Locked)?)
            };
            tokio::task::spawn_blocking(move || {
                login_slot::LoginSlot::wrap(
                    &binding,
                    &login_machine_key()?,
                    password.as_bytes(),
                    data_key,
                    id,
                    label,
                )
            })
            .await
            .map_err(login_task_error)??
        };
        let guard = self.cache_key.lock().unwrap_or_else(|e| e.into_inner());
        if !self.live_source && guard.is_none() {
            return Err(ProviderError::Locked);
        }
        self.worker.commit_for_generation(generation, || {
            let _sync = self.slot_owner()?.sync_guard()?;
            self.slot_owner()?.save_slot(revision, epoch, slot)?;
            *self
                .pending_revocation
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
            Ok(slot_id)
        })
    }

    async fn hardware_entries(
        &self,
    ) -> Result<Vec<(String, String, rosec_core::HardwareCredential)>, ProviderError> {
        self.active_login_binding()?;
        Ok(self
            .slot_owner()?
            .hardware_slots()?
            .into_iter()
            .map(|slot| (slot.wrapper.id, slot.wrapper.label, slot.credential))
            .collect())
    }

    async fn cache_hardware_enrollments(
        &self,
    ) -> Result<Vec<(String, String, bool)>, ProviderError> {
        self.active_login_binding()?;
        let (slots, suspended) = self.slot_owner()?.stored_hardware()?;
        Ok(slots
            .into_iter()
            .map(|slot| (slot.wrapper.id, slot.wrapper.label, suspended))
            .collect())
    }

    async fn enroll_cache_hardware(
        &self,
        authorization: u128,
        secret: Zeroizing<[u8; 32]>,
        label: String,
        credential: rosec_core::HardwareCredential,
    ) -> Result<String, ProviderError> {
        use crate::{cache::login_slot, enrollment::HardwareSlot};
        credential.validate()?;
        let binding = HardwareSlot::binding(&self.active_login_binding()?, &credential);
        let _operation = self.cache_operation.lock().await;
        let (generation, revision, epoch) =
            self.consume_login_authorization(authorization, LoginPasswordSlotAction::Enroll)?;
        let key = {
            let guard = self.cache_key.lock().unwrap_or_else(|e| e.into_inner());
            login_slot::copy_key(guard.as_ref().ok_or(ProviderError::Locked)?)
        };
        let slot = tokio::task::spawn_blocking(move || {
            let id = format!("{:032x}", rand::random::<u128>());
            login_slot::LoginSlot::wrap(
                &binding,
                &login_machine_key()?,
                &secret[..],
                key,
                id,
                label,
            )
        })
        .await
        .map_err(login_task_error)??;
        let id = slot.id.clone();
        self.worker.commit_for_generation(generation, || {
            let owner = self.slot_owner()?;
            let _sync = owner.sync_guard()?;
            owner.save_hardware(
                revision,
                epoch,
                HardwareSlot {
                    credential,
                    wrapper: slot,
                },
            )?;
            Ok(id)
        })
    }

    async fn unlock_hardware_entry(
        &self,
        id: &str,
        secret: &[u8; 32],
    ) -> Result<(), ProviderError> {
        let binding = self.active_login_binding()?;
        let generation = self.worker.generation();
        let _operation = self.cache_operation.lock().await;
        let owner = self.slot_owner()?;
        owner.require_snapshot_access()?;
        let revision = owner.revision()?;
        let slot = owner
            .hardware_slots()?
            .into_iter()
            .find(|slot| slot.wrapper.id == id)
            .ok_or(ProviderError::NotFound)?;
        let tag = slot.wrapper.tag;
        self.require_active_login_slot(tag)?;
        let binding = crate::enrollment::HardwareSlot::binding(&binding, &slot.credential);
        let secret = Zeroizing::new(*secret);
        let key = tokio::task::spawn_blocking(move || {
            slot.wrapper
                .unwrap(&binding, &login_machine_key()?, &secret[..])
        })
        .await
        .map_err(login_task_error)??;
        // A named unlock may race an online unlock or target an already-open
        // provider. Verify the key, then preserve the authenticated session.
        let status: StatusResponse = self
            .worker
            .call_for_generation(generation, |plugin| {
                call_guest_json_no_input(plugin, "status")
            })
            .await?;
        if !status.locked {
            let _owner = self.restore_owner_guard(Some(revision), Some(tag))?;
            return self.worker.check_generation(generation);
        }
        self.unlock_from_cache(generation, Some((key, SlotVersion { revision, tag })))
            .await
    }

    async fn remove_login_password(
        &self,
        authorization: u128,
        id: &str,
    ) -> Result<(), ProviderError> {
        let _operation = self.cache_operation.lock().await;
        let (generation, revision, epoch) =
            self.consume_login_authorization(authorization, LoginPasswordSlotAction::Remove)?;
        self.worker.commit_for_generation(generation, || {
            let owner = self.slot_owner()?;
            match owner.remove_hardware(revision, epoch, id) {
                Err(ProviderError::NotFound) => {}
                result => return result,
            }
            if !self
                .login_password_slot()?
                .is_some_and(|(slot_id, _)| slot_id == id)
            {
                return Err(ProviderError::NotFound);
            }
            owner.remove_slot(revision, Some(epoch))
        })
    }

    fn logout_enrollment(&self) -> Option<Arc<dyn rosec_core::LogoutEnrollment>> {
        self.enrollment
            .as_ref()
            .map(|owner| Arc::clone(owner) as Arc<dyn rosec_core::LogoutEnrollment>)
            .or_else(|| {
                self.degraded_enrollment
                    .as_ref()
                    .map(|receipt| Arc::clone(receipt) as Arc<dyn rosec_core::LogoutEnrollment>)
            })
    }

    async fn lock_after_remote_logout(&self) -> Result<(), ProviderError> {
        if self.enrollment.is_none() && self.degraded_enrollment.is_none() {
            return self.lock().await;
        }
        let suspended = self.suspend_login_slot();
        self.stop_notifications();
        *self.cache_key.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.publish_locked();

        let _operation = self.cache_operation.lock().await;
        if let Some(revision) = suspended? {
            self.clean_revoked_slot(revision);
        }
        Ok(())
    }

    async fn unlock_with_login_password(
        &self,
        password: Zeroizing<String>,
    ) -> Result<(), ProviderError> {
        let binding = self.active_login_binding()?;
        let generation = self.worker.generation();
        let _operation = self.cache_operation.lock().await;
        self.worker.check_generation(generation)?;
        let revision = self.slot_owner()?.revision()?;
        let (slot, _) = self.load_active_login_slot()?;
        let tag = slot.tag;
        if self.live_source {
            let credential = tokio::task::spawn_blocking(move || {
                slot.unwrap_credential(&binding, &login_machine_key()?, password.as_bytes())
            })
            .await
            .map_err(login_task_error)??;
            self.worker.check_generation(generation)?;
            let owner_guard = self.unlock_owner_guard(Some(revision), Some(tag))?;
            let mut guard = SessionGuard {
                provider: self,
                done: false,
            };
            let response: SimpleResponse = self
                .worker
                .call_for_generation(generation, move |plugin| {
                    let _guard = owner_guard;
                    call_guest_json_sensitive(plugin, "unlock_with_credential_v1", &credential)
                })
                .await?;
            if !response.ok {
                return Err(map_unlock_guest_error(
                    self.user_facing_errors,
                    response.error,
                    response.error_kind,
                ));
            }
            self.commit_authenticated_unlock(
                generation,
                Some(revision),
                Some(tag),
                SystemTime::now(),
            )?;
            guard.done = true;
            return Ok(());
        }
        let key = tokio::task::spawn_blocking(move || {
            slot.unwrap(&binding, &login_machine_key()?, password.as_bytes())
        })
        .await
        .map_err(login_task_error)??;
        self.worker.check_generation(generation)?;
        self.unlock_from_cache(generation, Some((key, SlotVersion { revision, tag })))
            .await
    }

    async fn change_login_password(
        &self,
        old: Zeroizing<String>,
        new: Zeroizing<String>,
    ) -> Result<(), ProviderError> {
        let binding = self.active_login_binding()?;
        let generation = self.worker.generation();
        let _operation = self.cache_operation.lock().await;
        self.worker.check_generation(generation)?;
        let revision = self.slot_owner()?.revision()?;
        let (slot, epoch) = self.load_active_login_slot()?;
        let old_tag = slot.tag;
        let slot = tokio::task::spawn_blocking(move || {
            slot.rewrap(
                &binding,
                &login_machine_key()?,
                old.as_bytes(),
                new.as_bytes(),
            )
        })
        .await
        .map_err(login_task_error)??;
        self.worker.commit_for_generation(generation, || {
            let owner = self.slot_owner()?;
            let _sync = owner.sync_guard()?;
            self.require_active_login_slot(old_tag)?;
            owner.save_slot(revision, epoch, slot)
        })
    }

    fn last_synced_at(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        self.last_sync_time.lock().ok().and_then(|g| *g)
    }

    async fn lock(&self) -> Result<(), ProviderError> {
        // Stop notifications first (drops WebSocket before clearing auth).
        self.stop_notifications();
        self.login_authorization
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        // Clear host-held key material even if guest cleanup fails or times out.
        *self.cache_key.lock().unwrap_or_else(|e| e.into_inner()) = None;

        let resp: SimpleResponse = self.worker.lock().await?;
        if resp.ok {
            // Zeroize cache key and reset cache state.
            *self.cache_key.lock().unwrap_or_else(|e| e.into_inner()) = None;
            self.publish_locked();
            Ok(())
        } else {
            Err(self.guest_error(resp.error, resp.error_kind))
        }
    }

    async fn sync(&self) -> Result<(), ProviderError> {
        let generation = self.worker.generation();
        let offline_cache = self.offline_cache_enabled();
        // Serialize live reloads with unlock. Remote sync can revoke a dormant
        // slot even with caching disabled.
        let _operation = if offline_cache || self.live_source || self.enrollment.is_some() {
            Some(self.cache_operation.lock().await)
        } else {
            None
        };
        // Background sync — use quick mode so we don't block for ~100 s
        // on exponential backoff when the network is down.
        let proton = self.config.kind == "protonpass";
        // Proton must observe a failed fetch so that it can enforce the cache
        // policy and retain the session for a recoverable retry.
        if !proton {
            self.wait_for_readiness(true)
                .await
                .inspect_err(|_| self.mark_sync_failed())?;
        }

        // Snapshot the cached flag before sync — if we were cached and
        // sync succeeds, we need to (re)start notifications because
        // the access token was refreshed during recovery.
        let was_cached = self.cached.load(std::sync::atomic::Ordering::Relaxed);

        // If ownership cannot be verified, a live reload must fail closed
        // even before the worker can check the database.
        self.worker.check_generation(generation)?;
        let guard = SessionGuard {
            provider: self,
            done: !self.live_source,
        };
        // Keep same-account exclusion for both live reloads and remote checks.
        let _sync = if let Some(receipt) = self.live_receipt() {
            let _current = receipt.current_guard()?;
            Some(crate::enrollment::Enrollment::scope_sync_guard(
                &receipt.binding,
            )?)
        } else if let Some(owner) = &self.enrollment {
            Some(owner.refresh_guard().await?)
        } else if let Some(receipt) = &self.degraded_enrollment {
            let guard = crate::enrollment::Enrollment::scope_sync_guard(&receipt.binding)?;
            // The owner cannot be inspected. Suspend access before a remote check.
            rosec_core::LogoutEnrollment::revoke_local_unlock(receipt.as_ref())?;
            Some(guard)
        } else {
            None
        };
        self.worker.check_generation(generation)?;
        if let Some((owner, _)) = self.token_registration() {
            let current = owner
                .registration()?
                .ok_or(ProviderError::RegistrationRequired)?;
            if *self
                .registration_session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                != Some((generation, current.salt))
            {
                return Err(ProviderError::Unavailable(
                    "Authenticate online with the current provider registration to sync".into(),
                ));
            }
        }
        let mut revision = self
            .enrollment
            .as_ref()
            .filter(|_| !self.live_source)
            .map(|owner| owner.revision())
            .transpose()?;
        let deadline = self
            .last_synced_at()
            .and_then(|t| self.proton_cache_deadline(t.into()));
        let dispatch = self
            .worker
            .dispatch_for_generation(generation, move |plugin| {
                if !plugin.function_exists("sync") {
                    return (Err(ProviderError::NotSupported), CallOutcome::Clean);
                }
                if let Some(deadline) = deadline {
                    return call_guest_json(
                        plugin,
                        "sync",
                        &serde_json::json!({"retain_until_epoch_secs": deadline}),
                    );
                }
                call_guest_json_no_input::<SyncResponse>(plugin, "sync")
            });
        let resp = if self.live_source {
            // Lock the current session on failure, but retain the slot. A later
            // unlock must still open the live database with all its factors.
            let mut guard = guard;
            let result = dispatch.await;
            guard.done = match &result {
                // No guest reload took place (e.g. a full worker queue).
                Err(_) | Ok(Err(ProviderError::NotSupported)) => true,
                Ok(Ok(response)) => response.result.ok,
                Ok(Err(_)) => false,
            };
            result.flatten().map(|response| response.result)
        } else {
            self.check_remote_session(revision.as_mut(), dispatch).await
        }
        .inspect_err(|error| {
            if !matches!(
                error.kind(),
                ProviderError::Locked | ProviderError::NotSupported
            ) {
                self.mark_sync_failed();
            }
        })?;
        if resp.ok {
            // Sync succeeded — data confirmed live.
            let confirmed_at = SystemTime::now();
            self.cached
                .store(false, std::sync::atomic::Ordering::Relaxed);

            if let Ok(mut guard) = self.last_sync_time.lock() {
                *guard = Some(confirmed_at.into());
            }

            if offline_cache {
                self.try_export_cache(
                    generation,
                    confirmed_at,
                    revision.map(SnapshotRevision::Sync),
                )
                .await;
            }

            // (Re)start notifications if we just recovered from cached mode
            // (token was refreshed) or if no notification task is running.
            if was_cached {
                self.start_notifications();
            }

            self.fire_callback(|cbs| {
                if let Some(ref cb) = cbs.on_sync_succeeded {
                    cb(true);
                }
            });
            Ok(())
        } else {
            if proton
                && self
                    .worker
                    .call_json_no_input::<StatusResponse>("status")
                    .await?
                    .locked
            {
                self.publish_proton_locked();
            } else {
                self.mark_sync_failed();
            }
            Err(self.guest_error(resp.error, resp.error_kind))
        }
    }

    async fn list_items(&self) -> Result<Vec<ItemMeta>, ProviderError> {
        let resp: ItemListResponse = self.worker.call_json_no_input("list_items").await?;
        if !resp.ok {
            return Err(self.guest_error(resp.error, resp.error_kind));
        }
        Ok(resp
            .items
            .into_iter()
            .filter_map(|w| to_item_meta(w, &self.config.id))
            .collect())
    }

    async fn search(&self, attrs: &Attributes) -> Result<Vec<ItemMeta>, ProviderError> {
        let req = SearchRequest {
            attributes: attrs.clone(),
        };
        let resp: ItemListResponse = self.worker.call_json("search", req).await?;
        if !resp.ok {
            return Err(self.guest_error(resp.error, resp.error_kind));
        }
        Ok(resp
            .items
            .into_iter()
            .filter_map(|w| to_item_meta(w, &self.config.id))
            .collect())
    }

    async fn get_item_attributes(&self, id: &str) -> Result<ItemAttributes, ProviderError> {
        let req = ItemIdRequest { id: id.to_owned() };
        let resp: ItemAttributesResponse =
            self.worker.call_json("get_item_attributes", req).await?;
        if !resp.ok {
            return Err(self.guest_error(resp.error, resp.error_kind));
        }
        Ok(ItemAttributes {
            public: resp.public,
            secret_names: resp.secret_names,
        })
    }

    async fn get_secret_attr(&self, id: &str, attr: &str) -> Result<SecretBytes, ProviderError> {
        let req = SecretAttrRequest {
            id: id.to_owned(),
            attr: attr.to_owned(),
        };
        let resp: SecretAttrResponse = self.worker.call_json("get_secret_attr", req).await?;
        if !resp.ok {
            return Err(self.guest_error(resp.error, resp.error_kind));
        }
        let mut b64 = resp.value_b64.ok_or(ProviderError::NotFound)?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| ProviderError::Other(anyhow::anyhow!("invalid base64 from guest: {e}")));
        // Zeroize the base64 string — it contained the secret in encoded form.
        b64.zeroize();
        Ok(SecretBytes::new(bytes?))
    }

    async fn list_ssh_keys(&self) -> Result<Vec<SshKeyMeta>, ProviderError> {
        let resp: Option<SshKeyListResponse> = self
            .worker
            .call(|plugin| {
                if !plugin.function_exists("list_ssh_keys") {
                    return (
                        Ok::<Option<SshKeyListResponse>, ProviderError>(None),
                        CallOutcome::Clean,
                    );
                }
                let (result, outcome) =
                    call_guest_json_no_input::<SshKeyListResponse>(plugin, "list_ssh_keys");
                (result.map(Some), outcome)
            })
            .await?;
        let Some(resp) = resp else {
            return Ok(Vec::new());
        };
        if !resp.ok {
            return Err(self.guest_error(resp.error, resp.error_kind));
        }
        Ok(resp
            .keys
            .into_iter()
            .map(|w| to_ssh_key_meta(w, &self.config.id))
            .collect())
    }

    async fn get_ssh_private_key(&self, id: &str) -> Result<SshPrivateKeyMaterial, ProviderError> {
        let req = SshPrivateKeyRequest {
            item_id: id.to_owned(),
        };
        let resp: Option<SshPrivateKeyResponse> = self
            .worker
            .call(move |plugin| {
                if !plugin.function_exists("get_ssh_private_key") {
                    return (
                        Ok::<Option<SshPrivateKeyResponse>, ProviderError>(None),
                        CallOutcome::Clean,
                    );
                }
                let (result, outcome) = call_guest_json::<_, SshPrivateKeyResponse>(
                    plugin,
                    "get_ssh_private_key",
                    &req,
                );
                (result.map(Some), outcome)
            })
            .await?;
        let Some(resp) = resp else {
            return Err(ProviderError::NotSupported);
        };
        if !resp.ok {
            return Err(self.guest_error(resp.error, resp.error_kind));
        }
        let pem = resp.pem.ok_or(ProviderError::NotFound)?;
        Ok(SshPrivateKeyMaterial { pem })
    }

    async fn list_fido2_credentials(&self) -> Result<Vec<Fido2CredentialMeta>, ProviderError> {
        let resp: Option<Fido2CredentialListResponse> = self
            .worker
            .call(|plugin| {
                if !plugin.function_exists("list_fido2_credentials") {
                    return (
                        Ok::<Option<Fido2CredentialListResponse>, ProviderError>(None),
                        CallOutcome::Clean,
                    );
                }
                let (result, outcome) = call_guest_json_no_input::<Fido2CredentialListResponse>(
                    plugin,
                    "list_fido2_credentials",
                );
                (result.map(Some), outcome)
            })
            .await?;
        let Some(resp) = resp else {
            return Ok(Vec::new());
        };
        if !resp.ok {
            return Err(self.guest_error(resp.error, resp.error_kind));
        }
        Ok(resp
            .credentials
            .into_iter()
            .map(|w| to_fido2_credential_meta(w, &self.config.id))
            .collect())
    }

    async fn get_fido2_key(
        &self,
        item_id: &str,
        credential_id: &str,
    ) -> Result<Fido2KeyMaterial, ProviderError> {
        let req = Fido2KeyRequest {
            item_id: item_id.to_owned(),
            credential_id: credential_id.to_owned(),
        };
        let resp: Option<Fido2KeyResponse> = self
            .worker
            .call(move |plugin| {
                if !plugin.function_exists("get_fido2_key") {
                    return (
                        Ok::<Option<Fido2KeyResponse>, ProviderError>(None),
                        CallOutcome::Clean,
                    );
                }
                let (result, outcome) =
                    call_guest_json::<_, Fido2KeyResponse>(plugin, "get_fido2_key", &req);
                (result.map(Some), outcome)
            })
            .await?;
        let Some(resp) = resp else {
            return Err(ProviderError::NotSupported);
        };
        if !resp.ok {
            return Err(self.guest_error(resp.error, resp.error_kind));
        }
        let pem = resp.pem.ok_or(ProviderError::NotFound)?;
        Ok(Fido2KeyMaterial { pem })
    }

    /// Check whether the remote has changed since the last sync.
    ///
    /// If the guest exports `check_remote_changed`, delegate to it with an
    /// ISO-8601 timestamp derived from `last_synced_at()`. Bitwarden SM uses
    /// this timestamp for delta sync. PM tracks its own server revision.
    ///
    /// If the guest does not export the function, falls back to the trait
    /// default (`Ok(true)` — assume changed, trigger a full sync).
    async fn check_remote_changed(&self) -> Result<bool, ProviderError> {
        if self.config.kind == "protonpass" {
            // This provider fetches the complete vault on every scheduled sync.
            return Ok(true);
        }
        let Some(last_sync) = self.last_synced_at() else {
            return Ok(true);
        };
        if self.offline_cache_enabled() {
            // A live sync can succeed while its snapshot write fails. Retry
            // even with unlimited cache age, before trusting a guest's poll.
            let written = *self
                .last_cache_write
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(written) = written.filter(|&t| t >= SystemTime::from(last_sync)) else {
                return Ok(true);
            };
            // Leave half the snapshot's lifetime for renewal retries.
            let max_age = self.config.cache.max_age();
            if !max_age.is_zero() && written.elapsed().map_or(true, |age| age >= max_age / 2) {
                return Ok(true);
            }
        }

        self.wait_for_readiness(true).await?;

        let req = crate::protocol::CheckRemoteChangedRequest {
            last_synced_iso8601: last_sync.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        };

        let resp: Option<crate::protocol::CheckRemoteChangedResponse> = self
            .worker
            .call(move |plugin| {
                if !plugin.function_exists("check_remote_changed") {
                    return (
                        Ok::<Option<crate::protocol::CheckRemoteChangedResponse>, ProviderError>(
                            None,
                        ),
                        CallOutcome::Clean,
                    );
                }
                let (result, outcome) = call_guest_json::<
                    _,
                    crate::protocol::CheckRemoteChangedResponse,
                >(plugin, "check_remote_changed", &req);
                (result.map(Some), outcome)
            })
            .await?;

        let Some(resp) = resp else {
            // No guest support — assume changed (safe default).
            return Ok(true);
        };

        if !resp.ok {
            // On guest error, assume changed so the host falls back to full sync.
            debug!(provider = %self.config.id, error = ?resp.error,
                "check_remote_changed guest error, assuming changed");
            return Ok(true);
        }

        Ok(resp.has_changes)
    }
}

/// Query guest capabilities. The provider adds any host-managed capabilities separately.
pub(crate) fn query_capabilities(plugin: &mut Plugin, provider_id: &str) -> Vec<Capability> {
    if !plugin.function_exists("capabilities") {
        return Vec::new();
    }
    match call_guest_json_no_input::<CapabilitiesResponse>(plugin, "capabilities").0 {
        Ok(resp) => resp
            .capabilities
            .iter()
            .filter_map(|s| parse_capability(s))
            .collect(),
        Err(e) => {
            warn!(provider = %provider_id, "capabilities call failed: {e}");
            Vec::new()
        }
    }
}

/// Query attribute descriptors from the guest, leak into `&'static [AttributeDescriptor]`.
pub(crate) fn query_attribute_descriptors(
    plugin: &mut Plugin,
    provider_id: &str,
) -> &'static [AttributeDescriptor] {
    if !plugin.function_exists("attribute_descriptors") {
        return &[];
    }
    match call_guest_json_no_input::<crate::protocol::AttributeDescriptorsResponse>(
        plugin,
        "attribute_descriptors",
    )
    .0
    {
        Ok(resp) => {
            let descs: Vec<AttributeDescriptor> = resp
                .descriptors
                .into_iter()
                .map(leak_attribute_descriptor)
                .collect();
            if descs.is_empty() {
                &[]
            } else {
                Box::leak(descs.into_boxed_slice())
            }
        }
        Err(e) => {
            warn!(provider = %provider_id, "attribute_descriptors call failed: {e}");
            &[]
        }
    }
}

/// Query auth fields from the guest, leak into `&'static [AuthField]`.
pub(crate) fn query_auth_fields(plugin: &mut Plugin, provider_id: &str) -> &'static [AuthField] {
    if !plugin.function_exists("auth_fields") {
        return &[];
    }
    match call_guest_json_no_input::<AuthFieldsResponse>(plugin, "auth_fields").0 {
        Ok(resp) => {
            let fields: Vec<AuthField> = resp.fields.into_iter().map(leak_auth_field).collect();
            if fields.is_empty() {
                &[]
            } else {
                Box::leak(fields.into_boxed_slice())
            }
        }
        Err(e) => {
            warn!(provider = %provider_id, "auth_fields call failed: {e}");
            &[]
        }
    }
}

/// Query registration info from the guest, leak strings into `&'static`.
pub(crate) fn query_registration_info(
    plugin: &mut Plugin,
    provider_id: &str,
) -> Option<RegistrationInfo> {
    if !plugin.function_exists("registration_info") {
        return None;
    }
    match call_guest_json_no_input::<RegistrationInfoResponse>(plugin, "registration_info").0 {
        Ok(resp) if resp.has_registration => {
            let instructions: &'static str = resp
                .instructions
                .map(|s| &*Box::leak(s.into_boxed_str()))
                .unwrap_or("");
            let fields: &'static [AuthField] = if resp.fields.is_empty() {
                &[]
            } else {
                let leaked: Vec<AuthField> = resp.fields.into_iter().map(leak_auth_field).collect();
                Box::leak(leaked.into_boxed_slice())
            };
            Some(RegistrationInfo {
                instructions,
                fields,
            })
        }
        Ok(_) => None,
        Err(e) => {
            warn!(provider = %provider_id, "registration_info call failed: {e}");
            None
        }
    }
}

/// Query readiness probes from the guest (called during `new()`).
pub(crate) fn query_readiness_probes(
    plugin: &mut Plugin,
    provider_id: &str,
) -> Vec<crate::protocol::ReadinessProbe> {
    if !plugin.function_exists("readiness_probes") {
        return Vec::new();
    }
    match call_guest_json_no_input::<crate::protocol::ReadinessProbesResponse>(
        plugin,
        "readiness_probes",
    )
    .0
    {
        Ok(resp) => {
            debug!(
                provider = %provider_id,
                count = resp.probes.len(),
                "queried readiness probes from guest",
            );
            resp.probes
        }
        Err(e) => {
            warn!(provider = %provider_id, "readiness_probes call failed: {e}");
            Vec::new()
        }
    }
}

/// Check whether a probe target's hostname is in the allowed hosts list.
///
/// Uses the same glob matching as Extism's built-in HTTP host function.
/// Materialise a `HashMap<String, Zeroizing<String>>` (or anything that
/// derefs to `String`) into the plain `HashMap<String, String>` shape the
/// WASM guest expects in `UnlockRequest`. The caller is responsible for
/// zeroizing the wrapping `UnlockRequest` after the guest call returns.
fn fields_to_plain<V>(fields: &HashMap<String, V>) -> HashMap<String, String>
where
    V: std::ops::Deref<Target = String>,
{
    fields
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
        .collect()
}

pub(crate) fn is_host_allowed(hostname: &str, allowed_hosts: &[String]) -> bool {
    allowed_hosts
        .iter()
        .any(|pattern| match glob::Pattern::new(pattern) {
            Ok(pat) => pat.matches(hostname),
            Err(_) => pattern == hostname,
        })
}

/// Maximum timeout for any single probe, regardless of what the guest
/// declares.  Prevents a malicious guest from setting `timeout_secs` to
/// `u32::MAX` and blocking the host thread for years.
const MAX_PROBE_TIMEOUT_SECS: u64 = 30;

/// Evaluate a single readiness probe natively on the host.
///
/// Returns `Ok(())` if the probe passes, or `Err(reason)` with a
/// human-readable explanation of why it failed.
///
/// When `timeout_override` is `Some(d)`, the probe timeout is clamped to
/// `d` regardless of what the guest declared.  This is used in quick mode
/// to fail fast when the network is down.
pub(crate) fn evaluate_probe(
    probe: &crate::protocol::ReadinessProbe,
    allowed_hosts: &[String],
    timeout_override: Option<Duration>,
    tls_mode: &rosec_core::config::TlsMode,
) -> Result<(), String> {
    match probe {
        crate::protocol::ReadinessProbe::Http {
            url,
            method,
            expected_status,
            timeout_secs,
        } => {
            let parsed =
                url::Url::parse(url).map_err(|e| format!("invalid probe URL '{url}': {e}"))?;
            let host = parsed
                .host_str()
                .filter(|h| !h.is_empty())
                .ok_or_else(|| format!("probe URL '{url}' has no valid host"))?;
            if !is_host_allowed(host, allowed_hosts) {
                return Err(format!("probe host '{host}' not in allowed_hosts"));
            }

            let timeout = match timeout_override {
                Some(d) => d,
                None => {
                    let clamped = u64::from(*timeout_secs).min(MAX_PROBE_TIMEOUT_SECS);
                    Duration::from_secs(clamped)
                }
            };

            // Build agent with redirects disabled to prevent SSRF via
            // an allowed host that 302-redirects to internal endpoints.
            // TLS mode is configurable per-provider via `tls_mode_probe`.
            let agent = crate::host_http::build_probe_agent(tls_mode);
            let req = ureq::http::request::Builder::new()
                .method(method.to_uppercase().as_str())
                .uri(url.as_str());
            let config = agent
                .configure_request(req.body(()).map_err(|e| format!("build request: {e}"))?)
                .http_status_as_error(false);
            let result = ureq::run(config.timeout_global(Some(timeout)).build());

            match result {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if let Some(expected) = expected_status
                        && status != *expected
                    {
                        return Err(format!(
                            "HTTP {method} {url}: got status {status}, expected {expected}"
                        ));
                    }
                    Ok(())
                }
                Err(e) => Err(format!("HTTP {method} {url}: {e}")),
            }
        }
        crate::protocol::ReadinessProbe::Tcp {
            host,
            port,
            timeout_secs,
        } => {
            if !is_host_allowed(host, allowed_hosts) {
                return Err(format!("probe host '{host}' not in allowed_hosts"));
            }

            let timeout = match timeout_override {
                Some(d) => d,
                None => {
                    let clamped = u64::from(*timeout_secs).min(MAX_PROBE_TIMEOUT_SECS);
                    Duration::from_secs(clamped)
                }
            };
            let addr = format!("{host}:{port}");
            let socket_addr = addr
                .to_socket_addrs()
                .map_err(|e| format!("DNS resolution failed for {addr}: {e}"))?
                .next()
                .ok_or_else(|| format!("no addresses resolved for {addr}"))?;

            TcpStream::connect_timeout(&socket_addr, timeout)
                .map(|_| ())
                .map_err(|e| format!("TCP connect to {addr}: {e}"))
        }
    }
}

/// Build init options (injecting `home_dir` if needed), call the guest
/// `init` function, and check the response.
///
/// `context` is used in error messages (e.g. `"init"`, `"re-init"`).
pub(crate) fn init_guest(
    plugin: &mut Plugin,
    config: &WasmProviderConfig,
    context: &str,
) -> Result<InitResponse, ProviderError> {
    let mut options = config.options.clone();
    if !options.contains_key("home_dir")
        && let Ok(home) = std::env::var("HOME")
    {
        debug!(provider = %config.id, home = %home, "injecting home_dir into guest options");
        options.insert("home_dir".into(), serde_json::Value::String(home));
    }

    // Log all options being sent to the guest (redact values that may be
    // sensitive — only log the keys and string lengths).
    for (key, val) in &options {
        match val {
            serde_json::Value::String(s) => {
                debug!(
                    provider = %config.id,
                    key = %key,
                    value_len = s.len(),
                    value_preview = %if s.len() <= 60 { s.as_str() } else { &s[..60] },
                    "guest {context} option",
                );
            }
            other => {
                debug!(
                    provider = %config.id,
                    key = %key,
                    value = %other,
                    "guest {context} option",
                );
            }
        }
    }

    let init_req = InitRequest {
        provider_id: config.id.clone(),
        provider_name: config.name.clone(),
        scoped_sm_cache: config.kind == "bitwarden-sm" && config.offline_cache,
        options,
    };
    let init_resp: InitResponse = call_guest_json(plugin, "init", &init_req).0?;
    if !init_resp.ok {
        return Err(ProviderError::Other(anyhow::anyhow!(
            "WASM plugin {context} failed: {}",
            init_resp.error.unwrap_or_else(|| "unknown error".into()),
        )));
    }
    Ok(init_resp)
}

/// Whether a `plugin.call()` failure occurred (as opposed to a
/// serialization/deserialization error).
///
/// When `plugin.call()` fails, the WASM instance may be in a corrupted
/// state (trap, timeout, OOM, host function error, guest panic).  The
/// plugin should be recreated.  Serialization failures happen before or
/// after the WASM call and do not affect the instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallOutcome {
    /// No WASM call failure — the error (if any) is from serialization.
    Clean,
    /// `plugin.call()` returned an error — the instance may be corrupted.
    PluginCallFailed,
}

/// Result of a guest call: the value or an error, plus whether the WASM
/// call itself failed (requiring plugin recreation).
pub(crate) type GuestCallResult<T> = (Result<T, ProviderError>, CallOutcome);

/// Execute `plugin.call()`, classify errors, and deserialize the JSON
/// output on success.
///
/// This is the shared core of [`call_guest_json`], [`call_guest_json_sensitive`],
/// and [`call_guest_json_no_input`].
fn dispatch_and_deserialize<O: DeserializeOwned>(
    plugin: &mut Plugin,
    func: &str,
    input: &[u8],
) -> GuestCallResult<O> {
    let output_bytes: &[u8] = match plugin.call(func, input) {
        Ok(b) => b,
        Err(error) => {
            let message = if error.root_cause().to_string() == "oom" {
                let message = format!(
                    "WASM call to {func} ran out of guest memory. Check wasm_memory_limit_mib for this provider."
                );
                tracing::error!(operation = func, %message);
                message
            } else {
                format!("WASM call to {func} failed")
            };
            return (
                Err(ProviderError::Other(anyhow::anyhow!(message))),
                CallOutcome::PluginCallFailed,
            );
        }
    };

    let result = match serde_json::from_slice(output_bytes) {
        Ok(val) => (Ok(val), CallOutcome::Clean),
        Err(_) => (
            Err(ProviderError::Other(anyhow::anyhow!(
                "invalid JSON output from {func}"
            ))),
            CallOutcome::PluginCallFailed,
        ),
    };
    // The C API exposes Extism's owned output allocation. No borrowed output
    // survives deserialization (O: DeserializeOwned), and exclusive Plugin access
    // prevents a concurrent call from resetting it while we wipe it.
    unsafe {
        let len = extism::sdk::extism_plugin_output_length(plugin) as usize;
        let ptr = extism::sdk::extism_plugin_output_data(plugin).cast_mut();
        if len > 0 && !ptr.is_null() {
            std::slice::from_raw_parts_mut(ptr, len).zeroize();
        }
    }
    result
}

/// Call a guest function with JSON input, deserialize JSON output.
pub(crate) fn call_guest_json<I: Serialize, O: DeserializeOwned>(
    plugin: &mut Plugin,
    func: &str,
    input: &I,
) -> GuestCallResult<O> {
    let input_bytes = match serde_json::to_vec(input) {
        Ok(b) => b,
        Err(e) => {
            return (
                Err(ProviderError::Other(anyhow::anyhow!(
                    "failed to serialize input for {func}: {e}"
                ))),
                CallOutcome::Clean,
            );
        }
    };

    dispatch_and_deserialize(plugin, func, &input_bytes)
}

/// Call a guest function with JSON input that may contain secrets.
///
/// Like [`call_guest_json`] but zeroizes the serialized input bytes after
/// the call completes, regardless of success or failure.  Use this for
/// any guest call whose input contains passwords or other sensitive data.
pub(crate) fn call_guest_json_sensitive<I: Serialize, O: DeserializeOwned>(
    plugin: &mut Plugin,
    func: &str,
    input: &I,
) -> GuestCallResult<O> {
    let mut input_bytes: Zeroizing<Vec<u8>> = match serde_json::to_vec(input) {
        Ok(b) => Zeroizing::new(b),
        Err(e) => {
            return (
                Err(ProviderError::Other(anyhow::anyhow!(
                    "failed to serialize input for {func}: {e}"
                ))),
                CallOutcome::Clean,
            );
        }
    };

    let result = dispatch_and_deserialize(plugin, func, &input_bytes);
    // Explicit zeroize before drop — defense-in-depth alongside Zeroizing's
    // Drop impl, which guarantees cleanup even on early-return / panic paths.
    input_bytes.zeroize();
    result
}

/// Call a guest function with no input (empty bytes), deserialize JSON output.
pub(crate) fn call_guest_json_no_input<O: DeserializeOwned>(
    plugin: &mut Plugin,
    func: &str,
) -> GuestCallResult<O> {
    dispatch_and_deserialize(plugin, func, &[])
}

/// Interactive unlock and restore can surface errors directly to the caller.
fn map_unlock_guest_error(
    public: bool,
    message: Option<String>,
    kind: Option<ErrorKind>,
) -> ProviderError {
    map_public_guest_error(if public { message } else { None }, kind)
}

/// Attach reviewed text only when the guest supplied a classification.
fn map_public_guest_error(message: Option<String>, kind: Option<ErrorKind>) -> ProviderError {
    // Without a category, `error` remains a legacy/internal exception.
    if kind.is_none() {
        return map_guest_error(None, kind);
    }
    let error = map_guest_error(None, kind);
    match message {
        Some(message) => error.with_detail(message),
        None => error,
    }
}

fn map_guest_error(message: Option<String>, kind: Option<ErrorKind>) -> ProviderError {
    let msg = message.unwrap_or_else(|| "unknown plugin error".into());
    match kind {
        Some(ErrorKind::Locked) => ProviderError::Locked,
        Some(ErrorKind::NotFound) => ProviderError::NotFound,
        Some(ErrorKind::NotSupported) => ProviderError::NotSupported,
        Some(ErrorKind::Unavailable) => ProviderError::Unavailable(msg),
        Some(ErrorKind::AlreadyExists) => ProviderError::AlreadyExists,
        Some(ErrorKind::InvalidInput) => ProviderError::InvalidInput(msg.into()),
        Some(ErrorKind::RegistrationRequired) => ProviderError::RegistrationRequired,
        Some(ErrorKind::AuthFailed) => ProviderError::AuthFailed,
        Some(ErrorKind::TwoFactorRequired) => {
            // Caller should use map_guest_2fa_error() for TwoFactorRequired
            // with the methods from SimpleResponse.  This fallback creates an
            // empty methods list.
            ProviderError::TwoFactorRequired { methods: vec![] }
        }
        Some(ErrorKind::Other) | None => ProviderError::Other(anyhow::anyhow!("{msg}")),
    }
}

/// Map a guest `TwoFactorRequired` response to a `ProviderError`, converting
/// the protocol `TwoFactorMethod` types to core types.
///
/// `ProviderError::TwoFactorRequired` carries no human-readable message, so
/// the guest's `message` field is intentionally not threaded through.
fn map_guest_2fa_error(methods: Option<Vec<crate::protocol::TwoFactorMethod>>) -> ProviderError {
    let core_methods: Vec<rosec_core::TwoFactorMethod> = methods
        .unwrap_or_default()
        .into_iter()
        .map(|m| rosec_core::TwoFactorMethod {
            id: m.id,
            label: m.label,
            prompt_kind: m.prompt_kind,
            challenge: m.challenge,
        })
        .collect();

    if core_methods.is_empty() {
        warn!("guest returned TwoFactorRequired but no methods");
    }
    ProviderError::TwoFactorRequired {
        methods: core_methods,
    }
}

/// Maximum length (UTF-8 bytes) accepted for guest-supplied item id.
pub const MAX_ITEM_ID_LEN: usize = 256;
/// Maximum length accepted for guest-supplied item label.
pub const MAX_ITEM_LABEL_LEN: usize = 1024;
/// Maximum length accepted for any single attribute key.
pub const MAX_ATTR_KEY_LEN: usize = 256;
/// Maximum length accepted for any single attribute value (large enough
/// for SSH public keys and similar).
pub const MAX_ATTR_VALUE_LEN: usize = 65_536;
/// Maximum number of attributes per item.
pub const MAX_ATTRS_PER_ITEM: usize = 256;

/// Sanity-check a guest-supplied `WasmItemMeta` before it lands in the
/// host's cache.  Returns a short reason string when the item should be
/// dropped — callers warn-log and skip rather than propagate, so a single
/// malformed item doesn't poison the rest of the provider's `list_items`
/// response.
fn validate_wasm_item_meta(w: &crate::protocol::WasmItemMeta) -> Result<(), String> {
    if w.id.is_empty() {
        return Err("empty id".into());
    }
    if w.id.len() > MAX_ITEM_ID_LEN {
        return Err(format!("id exceeds {MAX_ITEM_ID_LEN}B"));
    }
    if w.label.is_empty() {
        return Err("empty label".into());
    }
    if w.label.len() > MAX_ITEM_LABEL_LEN {
        return Err(format!("label exceeds {MAX_ITEM_LABEL_LEN}B"));
    }
    if w.attributes.len() > MAX_ATTRS_PER_ITEM {
        return Err(format!(
            "attribute count {} exceeds {MAX_ATTRS_PER_ITEM}",
            w.attributes.len()
        ));
    }
    for (k, v) in &w.attributes {
        if k.is_empty() {
            return Err("empty attribute key".into());
        }
        if k.len() > MAX_ATTR_KEY_LEN {
            return Err(format!("attribute key {k:?} exceeds {MAX_ATTR_KEY_LEN}B"));
        }
        if v.len() > MAX_ATTR_VALUE_LEN {
            return Err(format!(
                "attribute {k:?} value exceeds {MAX_ATTR_VALUE_LEN}B"
            ));
        }
    }
    Ok(())
}

fn to_item_meta(mut w: crate::protocol::WasmItemMeta, provider_id: &str) -> Option<ItemMeta> {
    if let Err(reason) = validate_wasm_item_meta(&w) {
        warn!(provider = %provider_id, item_id = %w.id, reason, "dropping invalid item from guest");
        return None;
    }
    // Overwrite rosec:provider with the registered provider_id so a guest
    // cannot impersonate another provider in the cache. Other reserved
    // attributes (rosec:type, rosec:totp) are guest-stampable by design —
    // e.g. rosec-gnome-keyring stamps rosec:type from the keyring's item_type.
    w.attributes.insert(
        rosec_core::ATTR_PROVIDER.to_string(),
        provider_id.to_owned(),
    );
    Some(ItemMeta {
        id: w.id,
        provider_id: provider_id.to_owned(),
        label: w.label,
        attributes: w.attributes,
        created: w
            .created_epoch_secs
            .map(|s| UNIX_EPOCH + Duration::from_secs(s)),
        modified: w
            .modified_epoch_secs
            .map(|s| UNIX_EPOCH + Duration::from_secs(s)),
        locked: false,
        attribute_hashes: None,
    })
}

/// Spawn a tokio task that drains `host_watch` events and dispatches them
/// into the guest's `on_path_changed` export.
///
fn to_ssh_key_meta(w: WasmSshKeyMeta, provider_id: &str) -> SshKeyMeta {
    SshKeyMeta {
        item_id: w.item_id,
        item_name: w.item_name,
        provider_id: provider_id.to_owned(),
        public_key_openssh: w.public_key_openssh,
        fingerprint: w.fingerprint,
        ssh_hosts: w.ssh_hosts,
        signing_principals: w.signing_principals,
        ssh_user: w.ssh_user,
        require_confirm: w.require_confirm,
        revision_date: w
            .revision_date_epoch_secs
            .map(|s| UNIX_EPOCH + Duration::from_secs(s)),
    }
}

fn to_fido2_credential_meta(w: WasmFido2CredentialMeta, provider_id: &str) -> Fido2CredentialMeta {
    Fido2CredentialMeta {
        item_id: w.item_id,
        credential_id: w.credential_id,
        item_name: w.item_name,
        provider_id: provider_id.to_owned(),
        rp_id: w.rp_id,
        rp_name: w.rp_name,
        user_handle: w.user_handle,
        user_name: w.user_name,
        user_display_name: w.user_display_name,
        algorithm: w.algorithm,
        counter: w.counter,
        discoverable: w.discoverable,
        require_uv: w.require_uv,
        revision_date: w
            .revision_date_epoch_secs
            .map(|s| UNIX_EPOCH + Duration::from_secs(s)),
    }
}

fn parse_capability(s: &str) -> Option<Capability> {
    match s {
        "sync" | "Sync" => Some(Capability::Sync),
        "write" | "Write" => Some(Capability::Write),
        "ssh" | "Ssh" => Some(Capability::Ssh),
        "key_wrapping" | "KeyWrapping" => Some(Capability::KeyWrapping),
        "password_change" | "PasswordChange" => Some(Capability::PasswordChange),
        "offline_cache" | "OfflineCache" => Some(Capability::OfflineCache),
        "notifications" | "Notifications" => Some(Capability::Notifications),
        "totp" | "Totp" => Some(Capability::Totp),
        "fido2" | "Fido2" => Some(Capability::Fido2),

        _ => None,
    }
}

/// Convert a `WasmAttributeDescriptor` (owned strings) to a core
/// `AttributeDescriptor` (`&'static` strings) by leaking the allocations.
fn leak_attribute_descriptor(w: WasmAttributeDescriptor) -> AttributeDescriptor {
    let name: &'static str = Box::leak(w.name.into_boxed_str());
    let description: &'static str = Box::leak(w.description.into_boxed_str());
    let item_types: &'static [&'static str] = if w.item_types.is_empty() {
        &[]
    } else {
        let leaked: Vec<&'static str> = w
            .item_types
            .into_iter()
            .map(|s| &*Box::leak(s.into_boxed_str()))
            .collect();
        Box::leak(leaked.into_boxed_slice())
    };
    AttributeDescriptor {
        name,
        sensitive: w.sensitive,
        item_types,
        description,
    }
}

/// Convert a `WasmAuthField` (owned strings) to a core `AuthField`
/// (`&'static` strings) by leaking the allocations.
fn leak_auth_field(w: crate::protocol::WasmAuthField) -> AuthField {
    let id: &'static str = Box::leak(w.id.into_boxed_str());
    let label: &'static str = Box::leak(w.label.into_boxed_str());
    let placeholder: &'static str = Box::leak(w.placeholder.into_boxed_str());
    let kind = match w.kind.as_str() {
        "password" => AuthFieldKind::Password,
        "secret" => AuthFieldKind::Secret,
        _ => AuthFieldKind::Text,
    };
    AuthField {
        id,
        label,
        placeholder,
        required: w.required,
        kind,
    }
}

#[cfg(test)]
#[path = "bitwarden_tests.rs"]
mod bitwarden_tests;

#[cfg(test)]
#[path = "keepassxc_tests.rs"]
mod keepassxc_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ErrorKind, TwoFactorMethod as ProtoTwoFactorMethod};

    #[test]
    fn http_probe_requires_200_unless_the_guest_overrides_it() {
        use crate::protocol::ReadinessProbe;
        let mut probe = serde_json::json!({"kind": "http", "url": "https://example.org/alive"});
        for (field, expected) in [
            (None, Some(200)),
            (Some(serde_json::json!(204)), Some(204)),
            (Some(serde_json::Value::Null), None),
        ] {
            if let Some(field) = field {
                probe["expected_status"] = field;
            }
            let ReadinessProbe::Http {
                expected_status, ..
            } = serde_json::from_value(probe.clone()).unwrap()
            else {
                panic!("expected an HTTP probe");
            };
            assert_eq!(expected_status, expected);
        }
    }

    #[test]
    fn map_2fa_totp_method() {
        let methods = vec![ProtoTwoFactorMethod {
            id: "0".into(),
            label: "Authenticator app (TOTP)".into(),
            prompt_kind: "text".into(),
            challenge: None,
        }];
        let err = map_guest_2fa_error(Some(methods));
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].id, "0");
        assert_eq!(methods[0].label, "Authenticator app (TOTP)");
        assert_eq!(methods[0].prompt_kind, "text");
        assert!(methods[0].challenge.is_none());
    }

    #[test]
    fn map_2fa_email_method_with_hint() {
        let methods = vec![ProtoTwoFactorMethod {
            id: "1".into(),
            label: "Email code (j***@example.com)".into(),
            prompt_kind: "text".into(),
            challenge: None,
        }];
        let err = map_guest_2fa_error(Some(methods));
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert_eq!(methods[0].id, "1");
        assert!(methods[0].label.contains("j***@example.com"));
    }

    #[test]
    fn map_2fa_duo_method() {
        let methods = vec![ProtoTwoFactorMethod {
            id: "2".into(),
            label: "Duo (passcode)".into(),
            prompt_kind: "text".into(),
            challenge: None,
        }];
        let err = map_guest_2fa_error(Some(methods));
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert_eq!(methods[0].id, "2");
        assert_eq!(methods[0].prompt_kind, "text");
    }

    #[test]
    fn map_2fa_yubikey_method() {
        let methods = vec![ProtoTwoFactorMethod {
            id: "3".into(),
            label: "YubiKey OTP (touch your key)".into(),
            prompt_kind: "text".into(),
            challenge: None,
        }];
        let err = map_guest_2fa_error(Some(methods));
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert_eq!(methods[0].id, "3");
        assert_eq!(methods[0].prompt_kind, "text");
    }

    #[test]
    fn map_2fa_fido2_method() {
        let methods = vec![ProtoTwoFactorMethod {
            id: "4".into(),
            label: "FIDO2 / WebAuthn security key".into(),
            prompt_kind: "fido2".into(),
            challenge: Some(r#"{"publicKey":{}}"#.into()),
        }];
        let err = map_guest_2fa_error(Some(methods));
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert_eq!(methods[0].id, "4");
        assert_eq!(methods[0].prompt_kind, "fido2");
        assert_eq!(methods[0].challenge.as_deref(), Some(r#"{"publicKey":{}}"#));
    }

    #[test]
    fn map_2fa_org_duo_method() {
        let methods = vec![ProtoTwoFactorMethod {
            id: "6".into(),
            label: "Organization Duo (passcode)".into(),
            prompt_kind: "text".into(),
            challenge: None,
        }];
        let err = map_guest_2fa_error(Some(methods));
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert_eq!(methods[0].id, "6");
        assert_eq!(methods[0].prompt_kind, "text");
    }

    #[test]
    fn map_2fa_multiple_methods_preserves_order() {
        let methods = vec![
            ProtoTwoFactorMethod {
                id: "0".into(),
                label: "TOTP".into(),
                prompt_kind: "text".into(),
                challenge: None,
            },
            ProtoTwoFactorMethod {
                id: "1".into(),
                label: "Email".into(),
                prompt_kind: "text".into(),
                challenge: None,
            },
            ProtoTwoFactorMethod {
                id: "4".into(),
                label: "FIDO2".into(),
                prompt_kind: "fido2".into(),
                challenge: None,
            },
        ];
        let err = map_guest_2fa_error(Some(methods));
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert_eq!(methods.len(), 3);
        assert_eq!(methods[0].id, "0");
        assert_eq!(methods[1].id, "1");
        assert_eq!(methods[2].id, "4");
    }

    #[test]
    fn map_2fa_empty_methods_list() {
        let err = map_guest_2fa_error(Some(vec![]));
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert!(methods.is_empty());
    }

    #[test]
    fn map_2fa_none_methods() {
        let err = map_guest_2fa_error(None);
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert!(methods.is_empty());
    }

    #[test]
    fn map_2fa_none_message_and_methods() {
        let err = map_guest_2fa_error(None);
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        assert!(methods.is_empty());
    }

    #[test]
    fn map_error_twofactor_fallback_has_empty_methods() {
        let err = map_guest_error(
            Some("two-factor required".into()),
            Some(ErrorKind::TwoFactorRequired),
        );
        let ProviderError::TwoFactorRequired { methods } = err else {
            panic!("expected TwoFactorRequired, got {err:?}");
        };
        // Fallback path produces empty methods — caller should have
        // used map_guest_2fa_error() instead.
        assert!(methods.is_empty());
    }

    #[test]
    fn unlock_and_restore_hide_unmarked_guest_error_text() {
        let private = "private guest response";
        for kind in [
            Some(ErrorKind::InvalidInput),
            Some(ErrorKind::Unavailable),
            Some(ErrorKind::Other),
            None,
        ] {
            let error = map_unlock_guest_error(false, Some(private.to_owned()), kind);
            assert!(!error.to_string().contains(private));
            assert!(error.detail().is_none());
        }
        let public = "The saved snapshot is incompatible";
        let error =
            map_unlock_guest_error(true, Some(public.to_owned()), Some(ErrorKind::InvalidInput));
        assert_eq!(error.to_string(), public);
    }

    #[test]
    fn public_guest_detail_preserves_auth_category_and_legacy_fallback() {
        let detail = "Proton rejected the saved personal access token";
        let public = map_public_guest_error(Some(detail.into()), Some(ErrorKind::AuthFailed));
        assert!(matches!(public.kind(), ProviderError::AuthFailed));
        assert_eq!(public.to_string(), detail);
        for unsafe_text in ["", "first line\nsecond line", "\x1b[2J", "\u{202e}hidden"] {
            let error =
                map_public_guest_error(Some(unsafe_text.into()), Some(ErrorKind::AuthFailed));
            assert_eq!(error.to_string(), "authentication failed");
        }
        let raw = "device registration failed: private HTTP response";
        let legacy = map_guest_error(Some(raw.into()), Some(ErrorKind::AuthFailed));
        assert_eq!(legacy.to_string(), "authentication failed");
        let unavailable = map_guest_error(Some(raw.into()), Some(ErrorKind::Unavailable));
        assert_eq!(unavailable.status_reason(), "provider unavailable");
        let internal = map_public_guest_error(Some(raw.into()), None);
        assert!(!internal.to_string().contains(raw));
        assert_eq!(internal.status_reason(), "provider error");
    }

    #[test]
    fn map_error_auth_failed() {
        let err = map_guest_error(Some("bad creds".into()), Some(ErrorKind::AuthFailed));
        assert!(matches!(err, ProviderError::AuthFailed));
    }

    #[test]
    fn map_error_locked() {
        let err = map_guest_error(None, Some(ErrorKind::Locked));
        assert!(matches!(err, ProviderError::Locked));
    }

    #[test]
    fn map_error_not_found() {
        let err = map_guest_error(None, Some(ErrorKind::NotFound));
        assert!(matches!(err, ProviderError::NotFound));
    }

    #[test]
    fn map_error_not_supported() {
        let err = map_guest_error(None, Some(ErrorKind::NotSupported));
        assert!(matches!(err, ProviderError::NotSupported));
    }

    #[test]
    fn map_error_unavailable_carries_message() {
        let err = map_guest_error(Some("server down".into()), Some(ErrorKind::Unavailable));
        match err {
            ProviderError::Unavailable(msg) => assert_eq!(msg, "server down"),
            other => panic!("expected Unavailable, got {other:?}"),
        }
    }

    #[test]
    fn map_error_already_exists() {
        let err = map_guest_error(None, Some(ErrorKind::AlreadyExists));
        assert!(matches!(err, ProviderError::AlreadyExists));
    }

    #[test]
    fn map_error_invalid_input() {
        let err = map_guest_error(Some("bad field".into()), Some(ErrorKind::InvalidInput));
        assert!(matches!(err, ProviderError::InvalidInput(_)));
    }

    #[test]
    fn map_error_registration_required() {
        let err = map_guest_error(None, Some(ErrorKind::RegistrationRequired));
        assert!(matches!(err, ProviderError::RegistrationRequired));
    }

    #[test]
    fn map_error_other_with_message() {
        let err = map_guest_error(Some("something broke".into()), Some(ErrorKind::Other));
        match err {
            ProviderError::Other(e) => assert!(e.to_string().contains("something broke")),
            other => panic!("expected Other, got {other:?}"),
        }
    }

    #[test]
    fn map_error_none_kind_falls_to_other() {
        let err = map_guest_error(Some("mystery".into()), None);
        assert!(matches!(err, ProviderError::Other(_)));
    }

    #[test]
    fn map_error_none_kind_none_message_uses_default() {
        let err = map_guest_error(None, None);
        match err {
            ProviderError::Other(e) => assert_eq!(e.to_string(), "unknown plugin error"),
            other => panic!("expected Other, got {other:?}"),
        }
    }

    fn meta_with(id: &str, label: &str, attrs: Vec<(&str, &str)>) -> crate::protocol::WasmItemMeta {
        crate::protocol::WasmItemMeta {
            id: id.to_string(),
            label: label.to_string(),
            attributes: attrs
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            created_epoch_secs: None,
            modified_epoch_secs: None,
        }
    }

    #[test]
    fn validate_accepts_typical_item() {
        let m = meta_with(
            "abc123",
            "Chromium Safe Storage",
            vec![("application", "Signal")],
        );
        assert!(validate_wasm_item_meta(&m).is_ok());
    }

    #[test]
    fn validate_rejects_empty_id_and_label() {
        let m = meta_with("", "x", vec![]);
        assert!(
            validate_wasm_item_meta(&m)
                .unwrap_err()
                .contains("empty id")
        );
        let m = meta_with("x", "", vec![]);
        assert!(
            validate_wasm_item_meta(&m)
                .unwrap_err()
                .contains("empty label")
        );
    }

    #[test]
    fn validate_rejects_oversize_fields() {
        let big = "x".repeat(MAX_ITEM_ID_LEN + 1);
        let m = meta_with(&big, "ok", vec![]);
        assert!(validate_wasm_item_meta(&m).unwrap_err().contains("id"));

        let big = "y".repeat(MAX_ITEM_LABEL_LEN + 1);
        let m = meta_with("ok", &big, vec![]);
        assert!(validate_wasm_item_meta(&m).unwrap_err().contains("label"));

        let big = "z".repeat(MAX_ATTR_VALUE_LEN + 1);
        let m = meta_with("ok", "ok", vec![("k", big.as_str())]);
        assert!(validate_wasm_item_meta(&m).unwrap_err().contains("value"));
    }

    #[test]
    fn to_item_meta_overwrites_guest_supplied_provider_attr() {
        // Guests legitimately stamp `rosec:type` and similar reserved attrs
        // (e.g. rosec-gnome-keyring); only `rosec:provider` is host-authoritative,
        // so a guest claiming a different provider_id must be silently corrected
        // rather than rejected — otherwise the whole item is dropped and the
        // backing keyring becomes invisible to the cache.
        let m = meta_with(
            "ok",
            "ok",
            vec![
                ("rosec:provider", "impersonated"),
                ("rosec:type", "generic"),
                ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
            ],
        );
        let meta = to_item_meta(m, "real-provider").expect("item must not be dropped");
        assert_eq!(
            meta.attributes.get("rosec:provider").map(String::as_str),
            Some("real-provider"),
            "host must overwrite a guest-supplied rosec:provider"
        );
        assert_eq!(
            meta.attributes.get("rosec:type").map(String::as_str),
            Some("generic"),
            "rosec:type stamped by the guest must be preserved"
        );
    }

    #[test]
    fn validate_rejects_too_many_attributes() {
        let mut m = meta_with("ok", "ok", vec![]);
        for i in 0..=MAX_ATTRS_PER_ITEM {
            m.attributes.insert(format!("k{i}"), "v".to_string());
        }
        assert!(
            validate_wasm_item_meta(&m)
                .unwrap_err()
                .contains("attribute count")
        );
    }

    #[test]
    fn to_item_meta_drops_invalid_returns_none() {
        let bad = meta_with("", "label", vec![]);
        assert!(to_item_meta(bad, "provider").is_none());
        let good = meta_with("id", "label", vec![("app", "Signal")]);
        assert!(to_item_meta(good, "provider").is_some());
    }
}
