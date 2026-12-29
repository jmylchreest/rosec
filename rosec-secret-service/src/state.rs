use std::collections::HashMap;
use std::collections::HashSet;
use std::os::unix::process::CommandExt as _;
use std::process::{Child, ExitStatus};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone)]
pub struct RemoteLogoutSource {
    id: String,
    instance: std::sync::Weak<dyn Provider>,
    enrollment: Option<Arc<dyn rosec_core::LogoutEnrollment>>,
}

impl RemoteLogoutSource {
    pub fn new(provider: &Arc<dyn Provider>) -> Self {
        Self {
            id: provider.id().to_owned(),
            instance: Arc::downgrade(provider),
            enrollment: provider.logout_enrollment(),
        }
    }

    fn matches(&self, provider: &Arc<dyn Provider>) -> bool {
        self.instance.ptr_eq(&Arc::downgrade(provider))
            || (provider.id() == self.id
                && self.enrollment.as_ref().is_some_and(|original| {
                    provider
                        .logout_enrollment()
                        .is_some_and(|current| original.identity() == current.identity())
                }))
    }
}

/// Cap how long we'll wait for a prompt subprocess. 120 s is comfortably past
/// any human interaction window; beyond that the prompt is hung and we kill
/// it rather than leaking a child + tying up the prompt mutex forever.
const PROMPT_WAIT_TIMEOUT: Duration = Duration::from_secs(120);

/// Wait for `child` to exit, capped at [`PROMPT_WAIT_TIMEOUT`]. On timeout,
/// SIGKILL the child and return an error.
fn wait_with_timeout(child: &mut Child) -> std::io::Result<ExitStatus> {
    use wait_timeout::ChildExt as _;
    match child.wait_timeout(PROMPT_WAIT_TIMEOUT)? {
        Some(status) => Ok(status),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("prompt did not exit within {PROMPT_WAIT_TIMEOUT:?}"),
            ))
        }
    }
}

use rosec_core::changes::{ChangesSince, Inventory, RefreshOutcome};
use rosec_core::config::{Config, PromptConfig};
#[cfg(unix)]
use rosec_core::prompt::start_response_readers;

use crate::item_cache::ItemCache;
use crate::lock_policy::LockPolicy;
use crate::prompt_manager::PromptManager;
use crate::provider_registry::ProviderRegistry;
use crate::sync_backoff::SyncBackoff;
use rosec_core::dedup::is_stale;
use rosec_core::router::Router;
use rosec_core::{
    ATTR_PROVIDER, ATTR_TYPE, Attributes, AutoLockPolicy, Capability, ItemMeta, ItemType,
    LoginPasswordSlotAction, Provider, ProviderError, SecretBytes, UnlockInput, metadata_matcher,
};
use tracing::{debug, info, warn};
use zbus::Connection;
use zbus::fdo::Error as FdoError;
use zeroize::Zeroizing;

use wildmatch::WildMatch;

use crate::item::{ItemState, SecretItem};
use crate::session::SessionManager;

// Thread-local storage for passing 2FA method metadata through `FdoError`
// (which can only carry a string).  Set in `map_provider_error` when the
// error is `TwoFactorRequired`, consumed in `unlock.rs` when the sentinel
// `"two_factor_required"` is detected.
//
// State is decomposed into four focused sub-structs (P3-12 complete):
// `registry` (providers + per-provider config), `cache` (item registry +
// metadata cache), `locks` (idle/max-unlocked + unlock/sync mutexes), and
// `prompts` (prompt registry + serialization mutex).  Methods on
// `ServiceState` that need cross-cutting access (prompt deregistration uses
// `conn`, hotreload_remove_provider purges `cache`) stay here as orchestration
// wrappers; the sub-structs only own data.
/// Per-provider failure tracking for circuit-breaker quarantine.
///
/// A provider with `failures >= QUARANTINE_THRESHOLD` is considered
/// unhealthy and `quarantine_until` is set into the future.  While
/// quarantined, the cache rebuild skips it without calling `list_items`.
/// Any success resets the counter and clears the quarantine.
#[derive(Debug, Default)]
struct ProviderHealth {
    failures: u32,
    quarantine_until: Option<std::time::Instant>,
}

/// Consecutive `list_items` errors needed to trigger a quarantine.
const QUARANTINE_THRESHOLD: u32 = 3;
/// Cap for the exponential backoff window (10 minutes).
const QUARANTINE_MAX_SECS: u64 = 600;

/// Buttons for a credential dialog or its final, informational screen.
#[derive(Clone, Copy)]
pub(crate) enum PromptActions<'a> {
    Standard,
    Fields { confirm: &'a str, cancel: &'a str },
    Notice,
}

impl<'a> PromptActions<'a> {
    pub(crate) fn fields(confirm: &'a str, cancel: &'a str) -> Self {
        Self::Fields { confirm, cancel }
    }

    pub(crate) fn notice() -> Self {
        Self::Notice
    }
}

pub struct ServiceState {
    /// Registered providers, ordering, and per-provider config (return-attr
    /// patterns and optional collection label).  See [`ProviderRegistry`].
    pub registry: ProviderRegistry,
    collections: RwLock<Arc<crate::collection_layout::CollectionLayout>>,
    config_path: std::sync::OnceLock<std::path::PathBuf>,
    collection_metadata_path: std::sync::OnceLock<std::path::PathBuf>,
    pub config_reload: tokio::sync::Mutex<()>,
    pub(crate) collection_reload: tokio::sync::Mutex<()>,
    pub router: Arc<Router>,
    pub sessions: Arc<SessionManager>,
    /// Item registry (mounted items, registered D-Bus paths, last-sync
    /// timestamp, persistent metadata cache).  See [`ItemCache`].
    pub cache: ItemCache,
    /// Per-provider health for circuit-breaker quarantine.
    provider_health: std::sync::Mutex<HashMap<String, ProviderHealth>>,
    /// The active D-Bus connection.  Behind `RwLock` so it can be swapped
    /// from a private bus to the session bus during live migration.
    conn: RwLock<Connection>,
    /// Idle/max-unlocked tracking and unlock/sync mutex registry.  See
    /// [`LockPolicy`].
    pub locks: LockPolicy,
    /// Tokio runtime handle.
    ///
    /// zbus dispatches D-Bus method calls on its own `async-io` executor, which
    /// has no Tokio reactor.  Any provider future that uses `reqwest` (or any
    /// other Tokio-dependent crate) must be spawned onto the Tokio runtime via
    /// this handle; otherwise `tokio::time::sleep` and friends will panic with
    /// "no reactor running".
    tokio_handle: tokio::runtime::Handle,
    /// Prompt registry, deferred ops, per-provider serialization mutex,
    /// and live `PromptConfig`.  See [`PromptManager`].
    pub prompts: PromptManager,
    /// The full non-provider configuration, kept live so background tasks always
    /// read the latest values rather than a snapshot taken at startup.
    live_config: Arc<RwLock<Config>>,
    pub events: rosec_events::EventCoordinator<String>,
    object_lock: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for ServiceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceState")
            .field("providers", &self.registry.order_snapshot())
            .finish()
    }
}

/// Bound concurrent provider work per refresh, including scheduled and D-Bus syncs.
const PROVIDER_REFRESH_CONCURRENCY: usize = 4;

/// Refill a slot as soon as any provider finishes. Restore registry order
/// only after the batch completes so a slow first result cannot stall the queue.
async fn provider_batch<F: Future>(jobs: Vec<F>) -> impl Iterator<Item = F::Output> {
    use futures_util::StreamExt as _;

    let mut results = futures_util::stream::iter(jobs.into_iter().enumerate())
        .map(|(position, job)| async move { (position, job.await) })
        .buffer_unordered(PROVIDER_REFRESH_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    results.sort_unstable_by_key(|(position, _)| *position);
    results.into_iter().map(|(_, result)| result)
}

/// A locked provider resets its polling interval. Skipped checks leave it unchanged.
pub enum ScheduledCheck {
    Locked(String),
    Attempted {
        provider_id: String,
        started: Instant,
        cached: bool,
        result: Result<bool, FdoError>,
    },
}

impl ServiceState {
    pub fn new(
        providers: Vec<Arc<dyn Provider>>,
        router: Arc<Router>,
        sessions: Arc<SessionManager>,
        conn: Connection,
        tokio_handle: tokio::runtime::Handle,
    ) -> Self {
        Self::new_with_config(
            providers,
            router,
            sessions,
            conn,
            tokio_handle,
            HashMap::new(),
            HashMap::new(),
            PromptConfig::default(),
            Config::default(),
        )
        .expect("implicit collection layout is valid")
    }

    /// Like `new`, but accepts per-provider `return_attr` patterns from config.
    ///
    /// `return_attr_map` maps provider ID → ordered glob patterns.  Providers
    /// not present in the map fall back to `DEFAULT_RETURN_ATTR`.
    pub fn new_with_return_attr(
        providers: Vec<Arc<dyn Provider>>,
        router: Arc<Router>,
        sessions: Arc<SessionManager>,
        conn: Connection,
        tokio_handle: tokio::runtime::Handle,
        return_attr_map: HashMap<String, Vec<String>>,
    ) -> Self {
        Self::new_with_config(
            providers,
            router,
            sessions,
            conn,
            tokio_handle,
            return_attr_map,
            HashMap::new(),
            PromptConfig::default(),
            Config::default(),
        )
        .expect("implicit collection layout is valid")
    }

    /// Full constructor: accepts `return_attr` patterns, collection map, `PromptConfig`,
    /// and the full live `Config` for hot-reload support.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_config(
        providers: Vec<Arc<dyn Provider>>,
        router: Arc<Router>,
        sessions: Arc<SessionManager>,
        conn: Connection,
        tokio_handle: tokio::runtime::Handle,
        return_attr_map: HashMap<String, Vec<String>>,
        collection_map: HashMap<String, String>,
        prompt_config: PromptConfig,
        initial_config: Config,
    ) -> anyhow::Result<Self> {
        let collections = Arc::new(crate::collection_layout::CollectionLayout::new(
            &initial_config,
            &providers,
        )?);
        let events = rosec_events::EventCoordinator::new(|meta| {
            make_item_path(
                crate::server::DEFAULT_COLLECTION_PATH,
                &meta.provider_id,
                &meta.id,
            )
        });
        let cache = ItemCache {
            items: events.projection(),
            ..ItemCache::new()
        };
        Ok(Self {
            collections: RwLock::new(collections),
            config_path: std::sync::OnceLock::new(),
            collection_metadata_path: std::sync::OnceLock::new(),
            config_reload: tokio::sync::Mutex::new(()),
            collection_reload: tokio::sync::Mutex::new(()),
            registry: ProviderRegistry::new(providers, return_attr_map, collection_map),
            router,
            sessions,
            cache,
            provider_health: std::sync::Mutex::new(HashMap::new()),
            conn: RwLock::new(conn),
            locks: LockPolicy::new(),
            tokio_handle,
            prompts: PromptManager::new(prompt_config),
            live_config: Arc::new(RwLock::new(initial_config)),
            events,
            object_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub(crate) fn collections(&self) -> Arc<crate::collection_layout::CollectionLayout> {
        Arc::clone(&self.collections.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn set_config_path(&self, path: std::path::PathBuf) {
        let _ = self.config_path.set(path);
    }

    pub fn collection_metadata_path(
        state_dir: &std::path::Path,
        config_path: &std::path::Path,
    ) -> std::io::Result<std::path::PathBuf> {
        use std::fmt::Write as _;
        let key = rosec_core::config_load::root_path_key(config_path)?;
        let mut name = String::with_capacity(69);
        for byte in key {
            write!(name, "{byte:02x}").expect("writing to a string");
        }
        name.push_str(".json");
        Ok(state_dir.join("rosec/collections").join(name))
    }

    pub fn set_collection_metadata_path(&self, path: std::path::PathBuf) {
        let _ = self.collection_metadata_path.set(path);
    }

    pub(crate) async fn persist_collection_alias(
        self: &Arc<Self>,
        name: &str,
        path: &str,
    ) -> zbus::fdo::Result<()> {
        use rosec_core::config::{ALL_COLLECTION_ID, valid_collection_component};
        if name == ALL_COLLECTION_ID || !valid_collection_component(name) {
            return Err(FdoError::InvalidArgs(
                "invalid or reserved collection alias".into(),
            ));
        }
        if self.config_path.get().is_none() && self.collections().alias(name) == path {
            return Ok(());
        }
        self.edit_collection_config(|config, layout| {
            let target = if path == "/" {
                None
            } else {
                let view = layout
                    .canonical
                    .get(path)
                    .ok_or_else(|| FdoError::InvalidArgs("unknown collection".into()))?;
                Some(view.id.as_str())
            };
            let old_target = if config
                .all_collection_aliases
                .iter()
                .any(|alias| alias == name)
            {
                Some(ALL_COLLECTION_ID)
            } else {
                config
                    .collection
                    .iter()
                    .find(|entry| entry.aliases.iter().any(|alias| alias == name))
                    .map(|entry| entry.id.as_str())
            };
            if old_target == target {
                return Ok(false);
            }
            rosec_core::config_edit::assign_collection_alias(
                &mut config.collection,
                &mut config.all_collection_aliases,
                name,
                target,
            )
            .map_err(|e| FdoError::InvalidArgs(e.to_string()))?;
            Ok(true)
        })
        .await
    }

    pub(crate) async fn persist_collection_label(
        self: &Arc<Self>,
        path: &str,
        label: String,
    ) -> zbus::fdo::Result<()> {
        self.edit_collection_config(|config, layout| {
            let view = layout
                .at(path)
                .ok_or_else(|| FdoError::UnknownObject("collection retired".into()))?;
            if view.label == label {
                return Ok(false);
            }
            if view.legacy {
                config.all_collection_label = Some(label);
            } else if let Some(entry) = config
                .collection
                .iter_mut()
                .find(|entry| entry.id == view.id)
            {
                entry.label = Some(label);
            }
            Ok(true)
        })
        .await
    }

    async fn edit_collection_config(
        self: &Arc<Self>,
        edit: impl FnOnce(
            &mut Config,
            &crate::collection_layout::CollectionLayout,
        ) -> zbus::fdo::Result<bool>,
    ) -> zbus::fdo::Result<()> {
        use rosec_core::config::resolve_collections;
        let _reload = self.config_reload.lock().await;
        let layout = self.collections();
        let config_path = self
            .config_path
            .get()
            .ok_or_else(|| FdoError::NotSupported("collection config is unavailable".into()))?;
        let lock_path = config_path.clone();
        let _edit_lock = tokio::task::spawn_blocking(move || {
            rosec_core::config_edit::lock_collection_config(&lock_path)
        })
        .await
        .map_err(|e| FdoError::Failed(e.to_string()))?
        .map_err(|e| FdoError::Failed(e.to_string()))?;
        let mut config = rosec_core::config_load::load(config_path)
            .map_err(|e| FdoError::Failed(e.to_string()))?
            .config;
        // Leave pending provider and collection changes to the config watcher.
        let live = self.live_config();
        if live.collection != config.collection
            || live.all_collection_aliases != config.all_collection_aliases
            || live.all_collection_label != config.all_collection_label
            || live
                .provider
                .iter()
                .map(|p| &p.id)
                .ne(config.provider.iter().map(|p| &p.id))
        {
            return Err(FdoError::Failed(
                "collection configuration is awaiting reload".into(),
            ));
        }
        if !edit(&mut config, &layout)? {
            return Ok(());
        }
        resolve_collections(&config.collection, &config.all_collection_aliases, |id| {
            self.provider_by_id(id)
                .map(|p| p.capabilities().contains(&Capability::Write))
        })
        .map_err(|e| FdoError::Failed(e.to_string()))?;
        rosec_core::config_edit::write_collections(
            config_path,
            &config.collection,
            &config.all_collection_aliases,
            config.all_collection_label.as_deref(),
        )
        .map_err(|e| FdoError::Failed(e.to_string()))?;
        self.reload_collections(&config)
            .await
            .map_err(|e| FdoError::Failed(e.to_string()))?;
        let mut live = self.live_config.write().unwrap_or_else(|e| e.into_inner());
        live.collection = config.collection;
        live.all_collection_aliases = config.all_collection_aliases;
        live.all_collection_label = config.all_collection_label;
        Ok(())
    }

    pub async fn reload_collections(self: &Arc<Self>, config: &Config) -> anyhow::Result<()> {
        let _reload = self.collection_reload.lock().await;
        let old = self.collections();
        let mut next =
            crate::collection_layout::CollectionLayout::new(config, &self.providers_ordered())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        if let Err(error) = crate::collection_metadata::apply(
            self.collection_metadata_path
                .get()
                .map(|path| path.as_path()),
            &old,
            &mut next,
            now,
        ) {
            tracing::warn!(%error, "could not persist collection timestamps");
            crate::collection_metadata::apply(None, &old, &mut next, now)?;
        }
        let layout = Arc::new(next);
        if *old == *layout {
            return Ok(());
        }
        let conn = self.conn();
        let server = conn.object_server();
        let mut added: Vec<String> = Vec::new();
        for (path, _) in layout.objects().filter(|(path, _)| old.at(path).is_none()) {
            if let Err(error) = crate::server::register_collection(&conn, self, &path).await {
                for path in &added {
                    let _ = server
                        .remove::<crate::collection::SecretCollection, _>(path.as_str())
                        .await;
                }
                return Err(error.into());
            }
            added.push(path);
        }
        {
            let projection_changed = old.legacy != layout.legacy;
            let _refresh = if projection_changed {
                Some(self.events.refresh_guard().await)
            } else {
                None
            };
            let mut current = self.collections.write().unwrap_or_else(|e| e.into_inner());
            if projection_changed {
                self.events.reproject(|inventory| {
                    if layout.legacy {
                        self.router
                            .dedup(inventory.items(), &self.registry.order_snapshot())
                    } else {
                        inventory.items()
                    }
                });
            }
            *current = Arc::clone(&layout);
        }
        for (path, _) in old.objects().filter(|(path, _)| layout.at(path).is_none()) {
            if let Err(error) = server
                .remove::<crate::collection::SecretCollection, _>(path.as_str())
                .await
            {
                tracing::warn!(%path, %error, "could not remove retired collection object");
            }
        }
        layout.log_changes_from(&old);
        self.events.wake();
        Ok(())
    }

    pub(crate) fn item_path(&self, provider: &str, item_id: &str) -> String {
        make_item_path(crate::server::DEFAULT_COLLECTION_PATH, provider, item_id)
    }

    pub(crate) async fn collection_is_locked(
        &self,
        view: &crate::collection_layout::CollectionView,
    ) -> bool {
        for provider in self.providers_ordered() {
            if view.includes(provider.id())
                && provider.status().await.is_ok_and(|status| !status.locked)
            {
                return false;
            }
        }
        true
    }

    /// Subscribe to revision wakeups. Read `changes_since` after each wakeup;
    /// watch coalesces wakeups, while the bounded journal retains individual commits.
    pub fn subscribe_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.events.subscribe()
    }
    pub fn changes_since(&self, revision: u64) -> ChangesSince {
        self.events.changes_since(revision)
    }
    pub fn change_snapshot(&self) -> (u64, Vec<ItemMeta>) {
        self.events.snapshot()
    }
    pub fn note_provider_content_changed(&self, provider: &str) {
        self.events.note_hint(provider);
    }
    fn set_cached_lock(&self, provider: Option<&str>, locked: bool) {
        let providers = provider
            .map(|id| vec![id.to_owned()])
            .unwrap_or_else(|| self.registry.order_snapshot());
        self.events.set_locked(provider, locked, &providers);
    }
    fn edit_inventory(
        &self,
        edit: impl FnOnce(&mut Inventory, &mut HashMap<String, ItemMeta>) -> Option<String>,
    ) {
        self.events.edit(edit);
    }

    pub fn conn(&self) -> Connection {
        self.conn.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replace the active D-Bus connection (used during private→session bus
    /// migration).  Callers must re-register objects on the new connection's
    /// `ObjectServer` after swapping.
    pub fn swap_conn(&self, new_conn: Connection) {
        let mut guard = self.conn.write().unwrap_or_else(|e| e.into_inner());
        *guard = new_conn;
    }

    /// Clear the set of registered D-Bus item paths.
    ///
    /// Used during bus migration so that `register_items()` re-registers
    /// all items on the new connection's `ObjectServer`.
    pub fn clear_registered_items(&self) {
        self.cache.clear_registered();
        self.wake_change_adapter();
    }

    /// Atomically replace the live config.
    ///
    /// Called by the config hot-reload watcher whenever the config file changes.
    /// Background tasks reading `live_config()` on their next tick will
    /// automatically pick up the new values without any restart.
    pub fn update_live_config(&self, new_config: Config) {
        if let Ok(mut guard) = self.live_config.write() {
            *guard = new_config.clone();
        }
        self.prompts.update_config(new_config.prompt);
    }

    pub fn live_config(&self) -> Config {
        self.live_config
            .read()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    /// Return a snapshot of the current prompt configuration.
    ///
    /// Used by the SSH agent to resolve the `rosec-prompt` binary and theme
    /// for per-key signing confirmation dialogs.
    pub fn prompt_config(&self) -> PromptConfig {
        self.prompts.config()
    }

    fn return_attr_patterns(&self, provider_id: &str) -> Vec<String> {
        self.registry.return_attr_patterns(provider_id)
    }

    /// Resolve the primary secret for an item using `return_attr` patterns.
    ///
    /// Iterates the configured (or default) patterns in order and returns the
    /// first sensitive attribute that the provider can resolve.  Falls back to
    /// `rosec_core::primary_secret()` if no pattern matches.
    pub async fn resolve_primary_secret(
        &self,
        provider: Arc<dyn Provider>,
        item_id: &str,
    ) -> Result<SecretBytes, ProviderError> {
        self.resolve_primary_secret_value(provider, item_id)
            .await
            .map(|value| value.bytes)
    }

    pub async fn resolve_primary_secret_value(
        &self,
        provider: Arc<dyn Provider>,
        item_id: &str,
    ) -> Result<rosec_core::SecretValue, ProviderError> {
        let patterns = self.return_attr_patterns(provider.id());
        rosec_core::selected_secret_value(&*provider, item_id, &patterns).await
    }

    /// Resolve a D-Bus item path to the `(provider, item_id)` pair needed by
    /// the rosec extension D-Bus methods.
    ///
    /// Looks the path up in the item cache to find the provider ID and item
    /// ID, then returns the provider arc.  Returns an `FdoError` if not found.
    pub fn provider_and_id_for_path(
        &self,
        item_path: &str,
    ) -> Result<(Arc<dyn Provider>, String), FdoError> {
        let items = self.cache.items.lock().map_err(|_| {
            map_provider_error(ProviderError::Unavailable(
                "items lock poisoned".to_string(),
            ))
        })?;
        let meta = items
            .get(item_path)
            .ok_or_else(|| FdoError::Failed(format!("item '{item_path}' not found in cache")))?;
        let item_id = meta.id.clone();
        let provider_id = meta.provider_id.clone();
        drop(items);

        let provider = self
            .provider_by_id(&provider_id)
            .ok_or_else(|| FdoError::Failed(format!("provider '{provider_id}' not found")))?;
        Ok((provider, item_id))
    }

    /// Resolve an item path to its provider and item ID, verifying the
    /// provider supports writes.
    ///
    /// Combines [`provider_and_id_for_path`] with a [`Capability::Write`]
    /// check.
    pub fn writable_provider_for_path(
        &self,
        item_path: &str,
    ) -> Result<(Arc<dyn Provider>, String), FdoError> {
        let (provider, item_id) = self.provider_and_id_for_path(item_path)?;
        require_capability(provider.as_ref(), Capability::Write)?;
        Ok((provider, item_id))
    }

    pub fn providers_ordered(&self) -> Vec<Arc<dyn Provider>> {
        self.registry.ordered()
    }

    pub fn provider_by_id(&self, id: &str) -> Option<Arc<dyn Provider>> {
        self.registry.by_id(id)
    }

    pub fn provider_order_snapshot(&self) -> Vec<String> {
        self.registry.order_snapshot()
    }

    /// Providers that declare **every** capability in `caps`, in provider
    /// (config) order. The generic basis for routing an operation to a
    /// provider that can serve all its requirements — e.g. `[Write, Fido2]`
    /// for storing a passkey, `[Write, Ssh]` for an SSH key.
    pub fn providers_with(&self, caps: &[Capability]) -> Vec<Arc<dyn Provider>> {
        self.providers_ordered()
            .into_iter()
            .filter(|p| rosec_core::supports_all(p.as_ref(), caps))
            .collect()
    }

    /// Select the provider for an operation requiring all of `caps`.
    ///
    /// `preferred_id` (e.g. `service.write_provider` for writes) wins when it
    /// exists **and** satisfies the full capability set; otherwise the first
    /// provider in config order that does. Returns `None` when none qualify.
    /// A stale/insufficient preference is logged, then falls back.
    pub fn select_provider(
        &self,
        caps: &[Capability],
        preferred_id: Option<&str>,
    ) -> Option<Arc<dyn Provider>> {
        if let Some(id) = preferred_id {
            match self.provider_by_id(id) {
                Some(p) if rosec_core::supports_all(p.as_ref(), caps) => return Some(p),
                Some(_) => warn!(
                    provider_id = %id,
                    ?caps,
                    "preferred provider does not satisfy the required capabilities, falling back"
                ),
                None => warn!(
                    provider_id = %id,
                    "preferred provider not found, falling back"
                ),
            }
        }
        self.providers_with(caps).into_iter().next()
    }

    /// Return the provider to use for plain write operations.
    ///
    /// Thin wrapper over [`Self::select_provider`] with `[Capability::Write]`
    /// and the `service.write_provider` preference. Passkey/SSH-key writes use
    /// `select_provider(&[Write, Fido2], …)` / `&[Write, Ssh]` directly.
    pub fn write_provider(&self) -> Option<Arc<dyn Provider>> {
        let config = self.live_config();
        self.select_provider(
            &[Capability::Write],
            config.service.write_provider.as_deref(),
        )
    }

    /// Providers that expose FIDO2 credentials (passkeys) for reading — the
    /// sources a WebAuthn frontend builds its credential registry from. Only
    /// providers declaring [`Capability::Fido2`] are returned, so a
    /// `getAssertion` never queries a provider that can't hold passkeys.
    pub fn fido2_providers(&self) -> Vec<Arc<dyn Provider>> {
        self.providers_with(&[Capability::Fido2])
    }

    /// The provider a `makeCredential` (passkey registration) writes into:
    /// one that is **both** writable and passkey-capable
    /// (`[Capability::Write, Capability::Fido2]`), honouring the
    /// `service.write_provider` preference when it qualifies. `None` when no
    /// provider can store passkeys — the ceremony must then fail cleanly
    /// rather than write a passkey somewhere that can't serve it back.
    pub fn fido2_write_provider(&self) -> Option<Arc<dyn Provider>> {
        let config = self.live_config();
        self.select_provider(
            &[Capability::Write, Capability::Fido2],
            config.service.write_provider.as_deref(),
        )
    }

    /// Resolve which writable provider should receive a `CreateItem` whose
    /// client attributes match `attrs`.
    ///
    /// Walks `metadata_cache` (the same source `SearchItems` reads from) and
    /// applies the canonical [`attributes_match`] predicate so the two
    /// operations agree on what "matching" means.  Returns the writable
    /// provider that owns the best matching item, so the caller can route the
    /// write there and update the item in place instead of creating a
    /// duplicate.  A match owned by a read-only provider does not block the
    /// operation — the caller is expected to fall back to the configured
    /// write provider and shadow the read-only copy; the dedup layer surfaces
    /// the priority winner to clients.
    ///
    /// When several writable providers own a match, prefer higher-priority
    /// providers (lower [`providers_ordered`] index); within a provider,
    /// prefer the most recently modified item, then `id` ASC for a stable
    /// tiebreak across runs.  Returns `Ok(None)` when no writable match
    /// exists.
    pub fn find_writable_match(
        &self,
        attrs: &Attributes,
    ) -> Result<Option<Arc<dyn Provider>>, FdoError> {
        let mut order: HashMap<String, usize> = HashMap::new();
        let mut writable: HashSet<String> = HashSet::new();
        for (idx, p) in self.providers_ordered().iter().enumerate() {
            let pid = p.id().to_string();
            if p.capabilities().contains(&Capability::Write) {
                writable.insert(pid.clone());
            }
            order.insert(pid, idx);
        }

        let mut candidates = self.search_items_entries(attrs)?;
        candidates.retain(|(_, m)| writable.contains(&m.provider_id));
        candidates.sort_by(|(_, a), (_, b)| {
            let ai = order.get(&a.provider_id).copied().unwrap_or(usize::MAX);
            let bi = order.get(&b.provider_id).copied().unwrap_or(usize::MAX);
            ai.cmp(&bi)
                .then_with(|| b.modified.cmp(&a.modified))
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(candidates
            .into_iter()
            .next()
            .and_then(|(_, m)| self.provider_by_id(&m.provider_id)))
    }

    /// Spawn `fut` on the Tokio runtime and await the result.
    ///
    /// zbus dispatches D-Bus handlers on an `async-io` executor that has no
    /// Tokio reactor.  Any future that internally uses `tokio::time`,
    /// `tokio::net`, or `reqwest` must be driven on the Tokio runtime.
    /// This method bridges the two executors by spawning onto the stored handle
    /// and awaiting the `JoinHandle` from the caller's async context.
    pub async fn run_on_tokio<F, T>(&self, fut: F) -> Result<T, FdoError>
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        self.tokio_handle
            .spawn(fut)
            .await
            .map_err(|e| FdoError::Failed(format!("tokio task panicked: {e}")))
    }

    /// Spawn `fut` on the stored Tokio runtime and return its `JoinHandle`.
    ///
    /// Unlike `run_on_tokio`, this does **not** await the handle — the caller
    /// receives it and can race it against other futures (e.g. a peer-disconnect
    /// signal) before deciding whether to abort it.
    pub fn spawn_on_tokio<F, T>(&self, fut: F) -> tokio::task::JoinHandle<T>
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        self.tokio_handle.spawn(fut)
    }

    pub fn provider_count(&self) -> usize {
        self.registry.count()
    }

    /// Hot-add a new provider at runtime.  No-op if the ID is already registered.
    pub fn hotreload_add_provider(&self, provider: Arc<dyn Provider>) {
        self.events.registry_change(|| self.registry.add(provider));
    }

    /// Reorder providers to match the given config ordering.
    ///
    /// Returns `true` if the ordering actually changed.
    pub fn reorder_providers(&self, new_order: &[String]) -> bool {
        self.registry.reorder(new_order)
    }

    /// Hot-remove a provider at runtime.
    ///
    /// Locks the provider first to zeroize in-memory secrets, then drops it,
    /// and purges its items from both caches.
    /// Returns `true` if a provider with that ID was found and removed.
    pub async fn hotreload_remove_provider(&self, id: &str) -> bool {
        let Some(provider) = self.events.remove_provider(id, || self.registry.remove(id)) else {
            return false;
        };
        if let Err(e) = provider.lock().await {
            warn!(provider_id = id, error = %e, "error locking provider during hot-remove");
        }
        true
    }

    /// Allocate a unique prompt D-Bus path for the given provider.
    pub fn allocate_prompt(&self, provider_id: &str) -> String {
        self.prompts.allocate(provider_id)
    }

    /// Like [`allocate_prompt`](Self::allocate_prompt) but also stashes a
    /// [`PendingOperation`](crate::prompt::PendingOperation) to execute after the
    /// prompt (unlock) succeeds.
    pub fn allocate_prompt_with_operation(
        &self,
        provider_id: &str,
        op: crate::prompt::PendingOperation,
    ) -> String {
        self.prompts.allocate_with_operation(provider_id, op)
    }

    /// Register on the initiating connection, and close the disconnect race
    /// between allocating state and publishing the object.
    pub async fn register_prompt(
        self: &Arc<Self>,
        conn: &Connection,
        owner: crate::session::SessionOwner,
        provider_id: String,
        op: crate::prompt::PendingOperation,
    ) -> Result<String, FdoError> {
        let path = self.prompts.allocate_owned(
            op,
            crate::prompt_manager::PromptRoute {
                owner: owner.clone(),
                conn: conn.clone(),
            },
        );
        let object = crate::prompt::SecretPrompt::new(path.clone(), provider_id, Arc::clone(self));
        if let Err(error) = conn.object_server().at(path.clone(), object).await {
            self.prompts.remove(&path);
            return Err(map_zbus_error(error));
        }
        let live = match zbus::fdo::DBusProxy::new(conn).await {
            Ok(proxy) => match owner.name.as_str().try_into() {
                Ok(name) => proxy.name_has_owner(name).await.unwrap_or(false),
                Err(_) => false,
            },
            Err(_) => false,
        };
        if !live || !self.prompts.contains_path(&path) {
            self.cancel_prompt(&path);
            let _ = conn
                .object_server()
                .remove::<crate::prompt::SecretPrompt, _>(path.as_str())
                .await;
            return Err(FdoError::Failed("prompt owner disconnected".into()));
        }
        Ok(path)
    }

    pub fn cancel_owner_prompts(&self, bus: &str, name: Option<&str>) {
        for path in self.prompts.owner_paths(bus, name) {
            self.cancel_prompt(&path);
        }
    }

    /// Retrieve and remove the pending operation for a completed prompt.
    pub fn take_pending_operation(
        &self,
        prompt_path: &str,
    ) -> Option<crate::prompt::PendingOperation> {
        self.prompts.take_pending_operation(prompt_path)
    }

    pub fn set_prompt_pid(&self, prompt_path: &str, pid: u32) -> bool {
        self.prompts.set_pid(prompt_path, pid)
    }

    /// Kill the active prompt subprocess (if any) and deregister the D-Bus
    /// object.  Safe to call after the child has exited.
    pub fn cancel_prompt(&self, prompt_path: &str) -> bool {
        let route = self.prompts.route(prompt_path);
        let Some(pid) = self.prompts.remove_and_get_pid(prompt_path) else {
            return false;
        };
        if let Some(child) = pid {
            child.terminate();
            tracing::debug!(prompt = %prompt_path, pid = child.pid, "prompt child terminated");
        }
        let conn = route
            .as_ref()
            .map(|route| route.conn.clone())
            .unwrap_or_else(|| self.conn());
        let path = prompt_path.to_string();
        self.spawn_on_tokio(async move {
            if let Ok(mut emitter) = zbus::object_server::SignalEmitter::new(&conn, path.as_str()) {
                if let Some(route) = &route {
                    let Ok(destination) = route.owner.name.as_str().try_into() else {
                        return;
                    };
                    emitter = emitter.set_destination(destination);
                }
                if let Err(error) =
                    crate::prompt::SecretPrompt::completed(&emitter, true, &zbus::Variant::from(""))
                        .await
                {
                    tracing::debug!(%error, "failed to emit prompt cancellation");
                }
            }
            let _ = conn
                .object_server()
                .remove::<crate::prompt::SecretPrompt, _>(path.as_str())
                .await;
        });
        true
    }

    /// Remove a completed prompt from the registry without killing the child.
    pub fn finish_prompt(&self, prompt_path: &str) {
        let conn = self
            .prompts
            .route(prompt_path)
            .map(|route| route.conn)
            .unwrap_or_else(|| self.conn());
        self.finish_prompt_on(&conn, prompt_path);
    }

    pub(crate) fn finish_prompt_on(&self, conn: &Connection, prompt_path: &str) {
        self.prompts.remove(prompt_path);
        let conn = conn.clone();
        let path = prompt_path.to_string();
        self.spawn_on_tokio(async move {
            if let Err(e) = conn
                .object_server()
                .remove::<crate::prompt::SecretPrompt, _>(path.as_str())
                .await
            {
                tracing::debug!(
                    prompt = %path,
                    error = %e,
                    "failed to deregister prompt object (may already be removed)"
                );
            }
        });
    }

    /// Get or create a per-provider Tokio mutex for serializing prompt tasks.
    pub(crate) fn prompt_mutex_for(&self, provider_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.prompts.mutex_for(provider_id)
    }

    /// Record that client activity has occurred (resets idle timer).
    pub fn touch_activity(&self) {
        self.locks.touch_activity();
    }

    /// Record that a provider has been unlocked (starts max-unlocked timer).
    pub(crate) fn mark_unlocked(&self) {
        self.locks.mark_unlocked();
    }

    pub(crate) fn mark_provider_unlocked(&self, provider_id: &str) {
        self.locks.mark_provider_unlocked(provider_id);
        self.mark_provider_unlocked_in_cache(provider_id);
    }

    /// Clear the unlock timestamp for all providers (all locked).
    pub fn mark_locked(&self) {
        self.locks.mark_all_locked();
    }

    pub(crate) fn clear_provider_unlocked(&self, provider_id: &str) {
        self.locks.clear_provider_unlocked(provider_id);
    }

    /// Returns `true` if no providers are currently tracked as unlocked.
    pub fn all_providers_locked(&self) -> bool {
        self.locks.all_providers_locked()
    }

    /// Returns `true` if the provider has been idle longer than `idle_minutes`.
    pub fn is_idle_expired(&self, idle_minutes: u64) -> bool {
        self.locks.is_idle_expired(idle_minutes)
    }

    /// Returns `true` if the provider has been unlocked longer than `max_minutes`.
    pub fn is_max_unlocked_expired(&self, max_minutes: u64) -> bool {
        self.locks.is_max_unlocked_expired(max_minutes)
    }

    pub fn is_provider_max_unlocked_expired(&self, provider_id: &str, max_minutes: u64) -> bool {
        self.locks
            .is_provider_max_unlocked_expired(provider_id, max_minutes)
    }

    /// Resolve the effective autolock policy for a given provider/vault ID.
    ///
    /// Looks up per-provider overrides from the live config and merges
    /// them on top of the global `[autolock]` section.  If no override is
    /// configured for this provider, returns the global policy as-is.
    pub fn effective_autolock_policy(&self, provider_id: &str) -> AutoLockPolicy {
        let config = self.live_config();
        let global = &config.autolock;

        let overrides = config
            .provider
            .iter()
            .find(|p| p.id == provider_id)
            .and_then(|p| p.autolock.as_ref());

        match overrides {
            Some(o) => global.merge(o),
            None => global.clone(),
        }
    }

    /// Lock a single provider by ID and update related state.
    pub async fn auto_lock_provider(&self, provider_id: &str) -> Result<(), FdoError> {
        let provider = self
            .provider_by_id(provider_id)
            .ok_or_else(|| FdoError::Failed(format!("provider '{provider_id}' not found")))?;
        self.run_on_tokio(async move { provider.lock().await })
            .await?
            .map_err(map_provider_error)?;
        self.clear_provider_unlocked(provider_id);
        self.mark_provider_locked_in_cache(provider_id);
        info!(provider = %provider_id, "provider auto-locked");
        Ok(())
    }

    /// Collect a password from the user for the given provider, using whichever
    /// prompt mechanism is appropriate for the current environment:
    ///
    /// 1. `SSH_ASKPASS` env var set → exec that program (stdout is the password)
    /// 2. `WAYLAND_DISPLAY` or `DISPLAY` set → spawn `rosec-prompt` GUI
    /// 3. `/dev/tty` available → spawn `rosec-prompt --tty` (reads /dev/tty)
    /// 4. None of the above → return `Err` (headless; user must run `rosec auth`)
    ///
    /// The `prompt_path` is recorded in `active_prompts` with the child PID so
    /// that `cancel_prompt` can kill it cleanly.
    ///
    /// # Security
    /// - The returned `Zeroizing<String>` scrubs the password on drop.
    /// - GUI/askpass stdout is read via a pipe into a line buffer; the buffer is
    ///   not heap-duplicated into `std::process::Output` (we never call
    ///   `child.wait_with_output()`).
    /// - The pipe read-end is closed immediately after the first line is read.
    pub fn spawn_prompt(
        self: &Arc<Self>,
        prompt_path: &str,
        provider_id: &str,
        label: &str,
        caller: Option<CallerInfo>,
    ) -> Result<Zeroizing<String>, FdoError> {
        use std::io::BufRead as _;
        use std::process::Stdio;

        tracing::debug!(%prompt_path, %provider_id, %label, "spawn_prompt called");

        let prompt_path = prompt_path.to_string();
        let provider_id_str = provider_id.to_string();
        if let Ok(askpass) = std::env::var("SSH_ASKPASS")
            && !askpass.is_empty()
        {
            tracing::debug!(program = %askpass, "using SSH_ASKPASS for prompt");
            // SAFETY: pre_exec runs after fork() in the child process.
            // setsid() is async-signal-safe and has no preconditions.
            let mut child = unsafe {
                std::process::Command::new(&askpass)
                    .arg(label) // prompt text as argv[1] (standard convention)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    // Detach from the calling terminal so Ctrl+C in the user's
                    // shell does not send SIGINT to this child.
                    .pre_exec(|| {
                        libc::setsid();
                        Ok(())
                    })
                    .spawn()
                    .map_err(|e| {
                        FdoError::Failed(format!("SSH_ASKPASS '{askpass}' failed to launch: {e}"))
                    })?
            };

            let pid = child.id();
            if !self.set_prompt_pid(&prompt_path, pid) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(FdoError::Failed("prompt cancelled".into()));
            }

            // Read exactly one line from stdout into a zeroizing buffer.
            let password = {
                let stdout = child
                    .stdout
                    .take()
                    .ok_or_else(|| FdoError::Failed("SSH_ASKPASS: no stdout pipe".to_string()))?;
                let mut reader = std::io::BufReader::new(stdout);
                let mut line = Zeroizing::new(String::new());
                reader
                    .read_line(&mut line)
                    .map_err(|e| FdoError::Failed(format!("SSH_ASKPASS read error: {e}")))?;
                // Drop the reader (closes pipe read end) before waiting.
                drop(reader);
                // Trim trailing newline in-place without allocating.
                while line.ends_with('\n') || line.ends_with('\r') {
                    let new_len = line.len() - 1;
                    // SAFETY: ASCII control chars are single-byte.
                    unsafe { line.as_mut_vec().truncate(new_len) };
                }
                line
            };

            let status = wait_with_timeout(&mut child);
            self.prompts.clear_pid(&prompt_path, pid);
            let status =
                status.map_err(|e| FdoError::Failed(format!("SSH_ASKPASS wait error: {e}")))?;

            if !status.success() || password.is_empty() {
                return Err(FdoError::Failed(
                    "SSH_ASKPASS: cancelled or empty".to_string(),
                ));
            }
            return Ok(password);
        }
        let PromptEnv {
            cfg: prompt_cfg,
            launch,
        } = self.resolve_prompt_env();
        if let Some((program, builtin_prompt, target)) = launch {
            let json = build_prompt_json(provider_id_str, label, &prompt_cfg, caller);

            let mut cmd = target
                .command(&program, builtin_prompt, &self.live_config().sandbox)
                .map_err(|e| FdoError::Failed(e.to_string()))?;
            let mut response_channel =
                rosec_core::prompt::prepare_response_channel(&mut cmd, builtin_prompt)
                    .map_err(|e| FdoError::Failed(format!("private prompt channel failed: {e}")))?;
            match cmd.spawn() {
                Ok(mut child) => {
                    let response_started = Instant::now();
                    let response_readers =
                        if let Some((reader, child_response)) = response_channel.take() {
                            drop(child_response);
                            Some(start_response_readers(&mut child, reader).map_err(|e| {
                                FdoError::Failed(format!("prompt response readers failed: {e}"))
                            })?)
                        } else {
                            None
                        };
                    let pid = child.id();
                    if !self.set_prompt_pid(&prompt_path, pid) {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(FdoError::Failed("prompt cancelled".into()));
                    }

                    if let Some(mut stdin) = child.stdin.take() {
                        use std::io::Write as _;
                        stdin.write_all(json.as_bytes()).map_err(|e| {
                            FdoError::Failed(format!("rosec-prompt stdin write: {e}"))
                        })?;
                        // stdin dropped here → EOF sent to child
                    }

                    // Drain built-in transport versions concurrently. An old
                    // helper ignores the descriptor and replies on stdout.
                    let response_line = if response_readers.is_none() {
                        let stdout = child.stdout.take().ok_or_else(|| {
                            FdoError::Failed("prompt backend: no stdout pipe".to_string())
                        })?;
                        let mut reader = std::io::BufReader::new(stdout);
                        let mut line = Zeroizing::new(String::new());
                        reader.read_line(&mut line).map_err(|e| {
                            FdoError::Failed(format!("prompt response read error: {e}"))
                        })?;
                        drop(reader);
                        Some(line)
                    } else {
                        None
                    };

                    let status = wait_with_timeout(&mut child);
                    self.prompts.clear_pid(&prompt_path, pid);
                    let status =
                        status.map_err(|e| FdoError::Failed(format!("rosec-prompt wait: {e}")))?;

                    if !status.success() {
                        return Err(FdoError::Failed("prompt cancelled".to_string()));
                    }

                    let mut map: HashMap<String, Zeroizing<String>> = if let Some(readers) =
                        response_readers
                    {
                        let response = readers
                            .read(PROMPT_WAIT_TIMEOUT.saturating_sub(response_started.elapsed()))
                            .map_err(|e| {
                                FdoError::Failed(format!("rosec-prompt response read: {e}"))
                            })?;
                        serde_json::from_slice(&response).map_err(|e| {
                            FdoError::Failed(format!("rosec-prompt JSON parse: {e}"))
                        })?
                    } else {
                        serde_json::from_str(
                            response_line
                                .as_ref()
                                .map(|line| line.as_str())
                                .unwrap_or_default()
                                .trim(),
                        )
                        .map_err(|e| FdoError::Failed(format!("rosec-prompt JSON parse: {e}")))?
                    };

                    // Each provider declares its own password field id; look
                    // it up on the provider so we know which key to extract.
                    let provider = self.provider_by_id(provider_id).ok_or_else(|| {
                        FdoError::Failed(format!("provider '{provider_id}' not found"))
                    })?;
                    let pw_id = provider.password_field().id.to_string();

                    // Move the password out (avoiding a clone); every parsed
                    // field value is zeroizing from the moment it is decoded.
                    let raw_pw = map.remove(&pw_id);
                    let password = raw_pw.filter(|v| !v.is_empty()).ok_or_else(|| {
                        FdoError::Failed("password field empty or missing".to_string())
                    })?;

                    return Ok(password);
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        && crate::prompt_env::open_terminal().is_ok() =>
                {
                    tracing::info!(%program, "prompt helper missing; using embedded TTY prompt");
                    return self.builtin_tty_prompt(&prompt_path, provider_id, label);
                }
                Err(e) => {
                    return Err(FdoError::Failed(format!(
                        "rosec-prompt failed to launch: {e}"
                    )));
                }
            }
        }
        tracing::debug!(
            %provider_id,
            "prompt dismissed: no display server, no controlling TTY, \
             and SSH_ASKPASS is not set — cannot prompt interactively"
        );
        Err(FdoError::Failed(format!(
            "headless: no display, no TTY, and SSH_ASKPASS is not set — \
             run `rosec auth {provider_id}` to unlock manually"
        )))
    }

    /// Snapshot the prompt configuration and resolve the binary path and
    /// display environment in one place.
    ///
    /// Thin wrapper around [`crate::prompt_env::resolve_prompt_env`]; kept
    /// as a method so that future seams (mock dispatcher in tests, alternate
    /// resolver per-collection, etc.) only need to override one entrypoint.
    fn resolve_prompt_env(&self) -> PromptEnv {
        crate::prompt_env::resolve_prompt_env(&self.prompts, &self.tokio_handle, &self.conn())
    }

    /// Launch `rosec-prompt` (or SSH_ASKPASS / built-in TTY) with arbitrary
    /// fields and return the full response map.
    ///
    /// Unlike [`spawn_prompt`], which always sends a single `password` field
    /// and returns just the password, this method accepts a pre-built JSON
    /// `fields` array and returns **all** field values from the prompt response.
    ///
    /// This is used by the GUI prompt 2FA flow: after the initial unlock
    /// returns `TwoFactorRequired`, the caller builds a fields array with
    /// the 2FA method selector and/or token input, launches a second prompt
    /// via this method, and feeds the response into `auth_provider`.
    ///
    /// # Security
    /// - All map values are wrapped in `Zeroizing<String>`.
    /// - Unused response values are zeroized when the map drops.
    pub(crate) fn spawn_prompt_fields(
        self: &Arc<Self>,
        prompt_path: &str,
        title: &str,
        message: &str,
        fields_json: &[serde_json::Value],
        caller: Option<CallerInfo>,
    ) -> Result<HashMap<String, Zeroizing<String>>, FdoError> {
        self.spawn_guided_prompt(
            prompt_path,
            title,
            message,
            fields_json,
            caller,
            PromptActions::Standard,
        )?
        .ok_or_else(|| FdoError::Failed("prompt cancelled".into()))
    }

    /// A dismissed dialog is a choice for the caller. Subprocess and transport
    /// failures stay errors so a broken prompt cannot silently skip a provider.
    pub(crate) fn spawn_guided_prompt(
        self: &Arc<Self>,
        prompt_path: &str,
        title: &str,
        message: &str,
        fields_json: &[serde_json::Value],
        caller: Option<CallerInfo>,
        actions: PromptActions<'_>,
    ) -> Result<Option<HashMap<String, Zeroizing<String>>>, FdoError> {
        use std::io::BufRead as _;

        tracing::debug!(%prompt_path, %title, "spawn_prompt_fields called");

        let PromptEnv {
            cfg: prompt_cfg,
            launch,
        } = self.resolve_prompt_env();

        let Some((program, builtin_prompt, target)) = launch else {
            tracing::debug!(
                %title,
                "prompt dismissed: no display server and no controlling TTY — \
                 cannot prompt interactively"
            );
            return Err(FdoError::Failed(
                "headless: no display, no TTY — cannot open interactive prompt".to_string(),
            ));
        };

        let json =
            build_prompt_fields_json(title, message, fields_json, &prompt_cfg, caller, actions);

        let mut cmd = target
            .command(&program, builtin_prompt, &self.live_config().sandbox)
            .map_err(|e| FdoError::Failed(e.to_string()))?;
        let mut response_channel =
            rosec_core::prompt::prepare_response_channel(&mut cmd, builtin_prompt)
                .map_err(|e| FdoError::Failed(format!("private prompt channel failed: {e}")))?;
        let mut child = cmd
            .spawn()
            .map_err(|e| FdoError::Failed(format!("rosec-prompt failed to launch: {e}")))?;
        let response_started = Instant::now();
        let response_readers =
            if let Some((reader, child_response)) = response_channel.take() {
                drop(child_response);
                Some(start_response_readers(&mut child, reader).map_err(|e| {
                    FdoError::Failed(format!("prompt response readers failed: {e}"))
                })?)
            } else {
                None
            };

        let pid = child.id();
        let prompt_path_owned = prompt_path.to_string();
        if !self.set_prompt_pid(&prompt_path_owned, pid) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(FdoError::Failed("prompt cancelled".into()));
        }

        // Write the request; stdin drops at scope end → EOF to the child.
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write as _;
            stdin
                .write_all(json.as_bytes())
                .map_err(|e| FdoError::Failed(format!("rosec-prompt stdin write: {e}")))?;
        }

        let response_line = if response_readers.is_none() {
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| FdoError::Failed("prompt backend: no stdout pipe".to_string()))?;
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = Zeroizing::new(String::new());
            reader
                .read_line(&mut line)
                .map_err(|e| FdoError::Failed(format!("rosec-prompt read error: {e}")))?;
            drop(reader);
            Some(line)
        } else {
            None
        };

        let status = wait_with_timeout(&mut child);
        self.prompts.clear_pid(&prompt_path_owned, pid);
        let status = status.map_err(|e| FdoError::Failed(format!("rosec-prompt wait: {e}")))?;

        if status.code() == Some(1) {
            return Ok(None);
        }
        if !status.success() {
            return Err(FdoError::Failed(format!("prompt exited with {status}")));
        }

        let result: HashMap<String, Zeroizing<String>> = if let Some(readers) = response_readers {
            let response = readers
                .read(PROMPT_WAIT_TIMEOUT.saturating_sub(response_started.elapsed()))
                .map_err(|e| FdoError::Failed(format!("rosec-prompt response read: {e}")))?;
            serde_json::from_slice(&response)
                .map_err(|e| FdoError::Failed(format!("rosec-prompt JSON parse: {e}")))?
        } else {
            serde_json::from_str(
                response_line
                    .as_ref()
                    .map(|line| line.as_str())
                    .unwrap_or_default()
                    .trim(),
            )
            .map_err(|e| FdoError::Failed(format!("rosec-prompt JSON parse: {e}")))?
        };

        Ok(Some(result))
    }

    /// Built-in TTY prompt: opens `/dev/tty` directly and collects the
    /// password using the daemon's own `read_hidden()`.
    ///
    /// This is the fallback when the external `rosec-prompt` binary is not
    /// installed.  It handles the same password field as the external prompt
    /// but skips the JSON subprocess protocol and GUI path entirely.
    ///
    /// # Security
    /// - The returned `Zeroizing<String>` scrubs the password on drop.
    /// - The TTY fd is opened read/write and closed immediately after use.
    /// - `TermiosGuard` inside `read_hidden` restores terminal echo even on
    ///   error paths.
    fn builtin_tty_prompt(
        &self,
        prompt_path: &str,
        provider_id: &str,
        label: &str,
    ) -> Result<Zeroizing<String>, FdoError> {
        use std::io::Write as _;
        use std::os::unix::io::AsRawFd as _;

        let provider = self
            .provider_by_id(provider_id)
            .ok_or_else(|| FdoError::Failed(format!("provider '{provider_id}' not found")))?;
        let pw_field = provider.password_field();

        // Open /dev/tty read-write so we can both write the prompt label and
        // read the password with echo disabled.
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| FdoError::Failed(format!("cannot open /dev/tty: {e}")))?;
        let fd = tty.as_raw_fd();

        {
            let mut w = &tty;
            let _ = write!(w, "\n{label}\n{}: ", pw_field.label);
            let _ = w.flush();
        }

        let cancellation = self
            .prompts
            .tty_cancel_reader(prompt_path)
            .map_err(|e| FdoError::Failed(format!("TTY prompt cancellation: {e}")))?;
        let password = crate::tty::read_hidden(fd, Some(cancellation.as_raw_fd()))
            .map_err(|e| FdoError::Failed(format!("built-in TTY prompt read error: {e}")))?;

        if password.is_empty() {
            return Err(FdoError::Failed(
                "password field empty or cancelled".to_string(),
            ));
        }
        Ok(password)
    }

    /// Lock all providers and clear auto-lock state.
    pub async fn auto_lock(&self) -> Result<(), FdoError> {
        self.auto_lock_ordered(self.providers_ordered(), None).await
    }

    /// Prioritize the source of a remote logout so other providers cannot delay its lock.
    pub async fn auto_lock_after_remote_logout(
        &self,
        source: &RemoteLogoutSource,
    ) -> Result<(), FdoError> {
        let _reload = self.config_reload.lock().await;
        let mut providers = self.providers_ordered();
        let Some(index) = providers.iter().position(|p| source.matches(p)) else {
            if let Some(owner) = &source.enrollment {
                owner.revoke_local_unlock().map_err(map_provider_error)?;
            }
            return Ok(());
        };
        providers.swap(0, index);
        let current = Arc::clone(&providers[0]);
        self.auto_lock_ordered(providers, Some(&current)).await
    }

    async fn auto_lock_ordered(
        &self,
        providers: Vec<Arc<dyn Provider>>,
        logout_source: Option<&Arc<dyn Provider>>,
    ) -> Result<(), FdoError> {
        let mut errors = Vec::new();
        for provider in providers {
            let id = provider.id().to_owned();
            let remote_logout = logout_source.is_some_and(|source| Arc::ptr_eq(source, &provider));
            let result = self
                .run_on_tokio(async move {
                    if remote_logout {
                        provider.lock_after_remote_logout().await
                    } else {
                        provider.lock().await
                    }
                })
                .await
                .and_then(|result| result.map_err(map_provider_error));
            match result {
                Ok(()) => {
                    self.clear_provider_unlocked(&id);
                    self.mark_provider_locked_in_cache(&id);
                }
                Err(error) => errors.push(format!("{id}: {error}")),
            }
        }
        if !errors.is_empty() {
            return Err(FdoError::Failed(errors.join(", ")));
        }
        self.mark_locked();
        // Mark all items in metadata_cache as locked so SearchItems returns
        // them in the `locked` partition (spec-compliant).
        self.mark_all_locked_in_cache();
        // Clear the activity timestamp so the idle check doesn't keep
        // re-firing every poll interval on an already-locked vault.
        self.locks.clear_activity();
        info!("all providers auto-locked");
        Ok(())
    }

    /// Check if any provider is locked and, if so, unlock it.
    ///
    /// This is a thin dispatcher: it runs the real work on the Tokio runtime
    /// via `tokio_handle.spawn` so that all `.await` points inside
    /// (tokio mutexes, reqwest calls, spawn_blocking) execute in a Tokio
    /// context, not on the zbus async-io executor thread.
    pub async fn ensure_unlocked(self: &Arc<Self>) -> Result<(), FdoError> {
        let this = Arc::clone(self);
        self.tokio_handle
            .spawn(async move { this.ensure_unlocked_inner().await })
            .await
            .map_err(|e| FdoError::Failed(format!("unlock task panicked: {e}")))?
    }

    /// Real implementation of the unlock flow — must be called only from a
    /// Tokio task context (i.e. via `ensure_unlocked`).
    ///
    /// Iterates all providers in configured order.  All providers require an
    /// interactive password to unlock — there is no silent/auto-unlock path.
    /// Returns a `locked::<id>` sentinel for the first locked provider found so
    /// the client (CLI or D-Bus caller) can prompt the user and call
    /// `AuthProvider` with the collected credentials.
    ///
    /// Uses a tokio mutex to prevent concurrent unlock flows.
    pub(crate) async fn ensure_unlocked_inner(&self) -> Result<(), FdoError> {
        // Quick check — skip the mutex if all providers are already unlocked.
        let mut any_locked = false;
        for provider in self.providers_ordered() {
            let status = provider.status().await.map_err(map_provider_error)?;
            if status.locked {
                any_locked = true;
                break;
            }
        }
        if !any_locked {
            return Ok(());
        }

        // Acquire the unlock mutex to prevent concurrent prompts.
        let _guard = self.locks.unlock_guard().await;

        // All providers require interactive unlock — return the sentinel for the
        // first locked one so the client can prompt and call AuthProvider.
        for provider in self.providers_ordered() {
            let status = provider.status().await.map_err(map_provider_error)?;
            if !status.locked {
                continue;
            }
            let provider_id = provider.id().to_string();
            tracing::debug!(provider = %provider_id, "provider is locked; client must call AuthProvider");
            return Err(FdoError::Failed(format!("locked::{provider_id}")));
        }

        self.mark_unlocked();
        self.touch_activity();
        Ok(())
    }

    /// Authenticate/unlock a specific provider using caller-supplied field values.
    ///
    /// Called by the `AuthProvider` D-Bus method (used by `rosec auth`).
    /// Dispatches to Tokio so that the unlock future runs on the Tokio reactor.
    ///
    /// After the target provider is successfully unlocked, an opportunistic
    /// sweep tries the same password against all other locked providers.
    pub async fn auth_provider(
        self: &Arc<Self>,
        provider_id: &str,
        fields: HashMap<String, Zeroizing<String>>,
    ) -> Result<(), FdoError> {
        let this = Arc::clone(self);
        let provider_id = provider_id.to_string();
        self.tokio_handle
            .spawn(async move {
                // Extract the password before auth_provider consumes `fields`,
                // so we can use it for the opportunistic sweep afterwards.
                let password_for_sweep = {
                    let provider = this.provider_by_id(&provider_id).ok_or_else(|| {
                        FdoError::Failed(format!("provider '{provider_id}' not found"))
                    })?;
                    let pw_field_id = provider.password_field().id;
                    fields.get(pw_field_id).cloned()
                };

                this.try_auth_provider(&provider_id, fields)
                    .await
                    .map_err(map_provider_error)?;
                // Sync fires on_sync_succeeded callbacks (e.g. SSH key rebuild)
                // immediately after unlock. Sync-incapable providers bail with
                // NotSupported before the cache rebuild, so rebuild directly on
                // failure — otherwise SearchItems stays empty post-unlock and
                // libsecret clients overwrite their entries.
                if let Err(e) = this.try_sync_provider(&provider_id).await {
                    if matches!(e, FdoError::NotSupported(_)) {
                        info!(provider = %provider_id, "post-auth sync skipped: provider does not support sync");
                    } else {
                        warn!(provider = %provider_id, "post-auth sync failed: {e}");
                    }
                    if let Err(rebuild_err) = this.refresh_cache_inner().await {
                        warn!(
                            provider = %provider_id,
                            error = %rebuild_err,
                            "post-auth cache rebuild failed"
                        );
                    }
                }

                // Opportunistically try the same password against other locked
                // providers.  Spawn as a detached task so the caller's D-Bus
                // response returns immediately — the sweep can take seconds
                // when it triggers full Bitwarden syncs.
                if let Some(password) = password_for_sweep {
                    let sweep_state = Arc::clone(&this);
                    let sweep_id = provider_id.clone();
                    tokio::spawn(async move {
                        sweep_state.opportunistic_sweep(&password, &sweep_id).await;
                        debug!("opportunistic sweep complete (from auth_provider)");
                    });
                }

                Ok(())
            })
            .await
            .map_err(|e| FdoError::Failed(format!("auth task panicked: {e}")))?
    }

    /// Authenticate a provider, returning the typed `ProviderError` on failure.
    ///
    /// Callers that need to cross the D-Bus boundary (where only strings are
    /// available) can map the result with `map_provider_error`.  Internal daemon
    /// code should match on the typed variants directly.
    pub(crate) async fn try_auth_provider(
        self: &Arc<Self>,
        provider_id: &str,
        fields: HashMap<String, Zeroizing<String>>,
    ) -> Result<(), ProviderError> {
        let provider = self.provider_by_id(provider_id).ok_or_else(|| {
            ProviderError::Other(anyhow::anyhow!("provider '{provider_id}' not found"))
        })?;
        self.try_auth_provider_instance(&provider, fields, None)
            .await
            .map(|_| ())
    }

    pub(crate) async fn try_auth_provider_instance(
        self: &Arc<Self>,
        provider: &Arc<dyn Provider>,
        fields: HashMap<String, Zeroizing<String>>,
        slot_action: Option<LoginPasswordSlotAction>,
    ) -> Result<Option<u128>, ProviderError> {
        let provider_id = provider.id();
        if !self.provider_is_current(provider_id, provider) {
            return Err(ProviderError::Locked);
        }

        let pw_field = provider.password_field();
        let pw_field_id = pw_field.id;

        let password_value = fields.get(pw_field_id).ok_or_else(|| {
            ProviderError::InvalidInput(
                format!("required field '{pw_field_id}' missing for provider '{provider_id}'")
                    .into(),
            )
        })?;

        if pw_field.required && password_value.is_empty() {
            return Err(ProviderError::InvalidInput(
                format!("field '{pw_field_id}' must not be empty").into(),
            ));
        }

        let password = password_value.clone();

        // Check for 2FA auth fields (injected by the TTY unlock flow after a
        // TwoFactorRequired challenge).  These are ephemeral per-unlock and go
        // into UnlockInput::WithAuth, NOT into registration_fields.
        let has_2fa = fields.contains_key("__2fa_method_id")
            && fields.get("__2fa_token").is_some_and(|v| !v.is_empty());

        let two_fa_fields: HashMap<String, Zeroizing<String>> = if has_2fa {
            fields
                .iter()
                .filter(|(k, _)| k.starts_with("__2fa_"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        } else {
            HashMap::new()
        };

        // Collect any non-empty registration/auth fields supplied alongside the password.
        // Sources: registration_info fields (first-time setup) and auth_fields (e.g. token
        // rotation). Empty values are excluded so optional fields left blank don't trigger
        // WithRegistration unnecessarily.
        //
        // The password field and 2FA fields are explicitly excluded — the password
        // is always passed via UnlockInput::password, and 2FA fields go into
        // UnlockInput::WithAuth::auth_fields.
        let reg_field_ids: std::collections::HashSet<&str> = provider
            .registration_info()
            .map(|ri| ri.fields.iter().map(|f| f.id).collect())
            .unwrap_or_default();
        let auth_field_ids: std::collections::HashSet<&str> =
            provider.auth_fields().iter().map(|f| f.id).collect();
        let mut all_extra_ids: std::collections::HashSet<&str> =
            reg_field_ids.union(&auth_field_ids).copied().collect();
        all_extra_ids.remove(pw_field_id);

        let registration_fields: HashMap<String, Zeroizing<String>> = fields
            .iter()
            .filter(|(k, v)| {
                all_extra_ids.contains(k.as_str()) && !v.is_empty() && !k.starts_with("__2fa_")
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let input = if has_2fa {
            UnlockInput::WithAuth {
                password,
                auth_fields: two_fa_fields,
            }
        } else if registration_fields.is_empty() {
            UnlockInput::Password(password)
        } else {
            UnlockInput::WithRegistration {
                password,
                registration_fields,
            }
        };

        let authorization = if let Some(action) = slot_action {
            Some(
                provider
                    .authenticate_login_password_slot(input, action)
                    .await?,
            )
        } else {
            provider.unlock(input).await?;
            None
        };

        if !self.provider_is_current(provider_id, provider) {
            return Err(ProviderError::Locked);
        }
        self.mark_provider_unlocked(provider_id);
        self.touch_activity();
        if slot_action == Some(LoginPasswordSlotAction::Enroll)
            && let Err(error) = self.refresh_provider_inventory(provider).await
        {
            warn!(provider = provider_id, %error, "post-auth cache rebuild failed");
        }
        info!(provider = %provider_id, "provider authenticated via AuthProvider");
        Ok(authorization)
    }

    pub(crate) async fn rotate_cached_login_password(
        &self,
        provider: &Arc<dyn Provider>,
        old: zeroize::Zeroizing<String>,
        new: zeroize::Zeroizing<String>,
        verify: impl AsyncFnOnce(&str) -> anyhow::Result<()>,
    ) -> Result<(), FdoError> {
        verify(&new)
            .await
            .map_err(|e| FdoError::Failed(e.to_string()))?;
        if !self.provider_is_current(provider.id(), provider) {
            return Err(FdoError::Failed(
                "Provider was replaced during password change".into(),
            ));
        }
        provider
            .change_login_password(old, new)
            .await
            .map_err(|error| FdoError::Failed(error.to_string()))
    }

    pub(crate) fn provider_is_current(&self, id: &str, provider: &Arc<dyn Provider>) -> bool {
        self.provider_by_id(id)
            .is_some_and(|current| Arc::ptr_eq(&current, provider))
    }

    pub(crate) async fn current_unlock_status(
        &self,
        provider: &Arc<dyn Provider>,
    ) -> Result<rosec_core::ProviderStatus, FdoError> {
        let status = provider.status().await;
        if !self.provider_is_current(provider.id(), provider) {
            return Err(FdoError::Failed(
                "Provider was replaced during unlock".into(),
            ));
        }
        status.map_err(|error| {
            FdoError::Failed(format!(
                "Could not verify unlock for '{}': {}",
                provider.id(),
                error.status_reason()
            ))
        })
    }

    pub(crate) async fn finish_local_unlock(
        self: &Arc<Self>,
        id: &str,
        provider: &Arc<dyn Provider>,
        sync_after_restore: bool,
    ) -> Result<(), FdoError> {
        if self.current_unlock_status(provider).await?.locked {
            return Err(map_provider_error(ProviderError::Locked));
        }
        let cached_provider = provider.capabilities().contains(&Capability::LoginPassword);
        if cached_provider {
            // The provider owns lock publication so a completed restore cannot
            // overwrite a subsequent remote lock in the shared inventory.
            self.locks.mark_provider_unlocked(id);
        } else {
            self.mark_provider_unlocked(id);
        }
        self.touch_activity();
        if let Err(error) = self.refresh_provider_inventory(provider).await {
            warn!(provider = id, %error, "post-unlock cache rebuild failed");
        }
        if self.current_unlock_status(provider).await?.locked {
            self.clear_provider_unlocked(id);
            self.mark_provider_locked_in_cache(id);
            return Err(map_provider_error(ProviderError::Locked));
        }
        if cached_provider && sync_after_restore {
            let state = Arc::clone(self);
            let id = id.to_owned();
            let provider = Arc::clone(provider);
            tokio::spawn(async move {
                if state.provider_is_current(&id, &provider)
                    && let Err(error) = state.try_sync_provider_instance(provider, false).await
                {
                    debug!(provider = id, %error, "post-unlock sync unavailable");
                }
            });
        }
        Ok(())
    }

    /// Try the password from a successful auth against all other locked providers.
    ///
    /// This is best-effort: failures are silently logged at `debug` level and
    /// never surface to the caller.  The goal is to reduce the number of
    /// password prompts when multiple providers share the same credentials.
    ///
    /// Only the password field is forwarded — registration fields, 2FA tokens,
    /// etc. are provider-specific and cannot be reused.
    pub(crate) async fn opportunistic_sweep(
        self: &Arc<Self>,
        password: &Zeroizing<String>,
        exclude_id: &str,
    ) {
        let providers: Vec<(String, Arc<dyn Provider>)> = self
            .registry
            .ordered()
            .into_iter()
            .filter(|p| p.id() != exclude_id)
            .map(|p| (p.id().to_string(), p))
            .collect();

        for (id, provider) in &providers {
            let locked = match provider.status().await {
                Ok(s) => s.locked,
                Err(_) => continue,
            };
            if !locked {
                continue;
            }

            // Map the password to this provider's expected field name.
            let pw_field_id = provider.password_field().id.to_string();
            let mut fields = HashMap::new();
            fields.insert(pw_field_id, password.clone());

            match self.try_auth_provider(id, fields).await {
                Ok(()) => {
                    info!(provider = %id, "opportunistic sweep: unlocked");
                    if let Err(e) = self.try_sync_provider(id).await {
                        debug!(provider = %id, "opportunistic sweep: post-unlock sync failed: {e}");
                    }
                }
                Err(e) => {
                    debug!(provider = %id, "opportunistic sweep: unlock failed (expected): {e}");
                }
            }
        }
    }

    /// Search items using glob patterns on their public attributes.
    ///
    /// This is a rosec extension — not part of the Secret Service spec.
    /// All patterns must match using wildmatch's `*` and `?` syntax.
    ///
    /// The special key `"name"` matches against the item label.
    ///
    /// Returns `(unlocked_paths, locked_paths)` — same shape as `SearchItems`.
    pub fn search_items_glob(
        &self,
        attrs: &HashMap<String, String>,
    ) -> Result<(Vec<String>, Vec<String>), FdoError> {
        self.search_items_glob_partition(attrs)
    }

    /// Partition cached items by whether their owning provider is currently
    /// unlocked, filtering by exact attribute match.
    ///
    /// This is what spec-level `Service::SearchItems` consumes: each cached
    /// `ItemMeta` carries a live `locked` flag (kept current by
    /// [`mark_provider_locked_in_cache`] / cache rebuild), so the partition
    /// is correct even when the owning provider is locked — the entry stays
    /// in the cache so its path can be returned in the `locked` list rather
    /// than erroring.
    ///
    /// Empty `attrs` returns every cached item.
    pub fn search_items_partition(
        &self,
        attrs: &HashMap<String, String>,
    ) -> Result<(Vec<String>, Vec<String>), FdoError> {
        let cache = self.cache.items.lock().map_err(|_| {
            map_provider_error(ProviderError::Unavailable(
                "items lock poisoned".to_string(),
            ))
        })?;

        let mut unlocked = Vec::new();
        let mut locked = Vec::new();

        let matches = metadata_matcher(attrs);
        for (path, meta) in cache.iter() {
            if !matches(meta) {
                continue;
            }
            if meta.locked {
                locked.push(path.clone());
            } else {
                unlocked.push(path.clone());
            }
        }

        Ok((unlocked, locked))
    }

    /// Like [`search_items_partition`] but returns `(path, ItemMeta)` pairs
    /// so callers can inspect `provider_id`, `attributes`, `locked`, etc. for
    /// routing or ranking.
    pub fn search_items_entries(
        &self,
        attrs: &HashMap<String, String>,
    ) -> Result<Vec<(String, ItemMeta)>, FdoError> {
        let cache = self.cache.items.lock().map_err(|_| {
            map_provider_error(ProviderError::Unavailable(
                "items lock poisoned".to_string(),
            ))
        })?;

        let mut results = Vec::new();
        let matches = metadata_matcher(attrs);
        for (path, meta) in cache.iter() {
            if matches(meta) {
                results.push((path.clone(), meta.clone()));
            }
        }
        Ok(results)
    }

    /// Glob-pattern variant of [`search_items_partition`].
    ///
    /// The special key `"name"` matches against the item label; every other
    /// key is matched against the corresponding attribute value using
    /// [`wildmatch`] semantics.  All patterns must match (AND).
    pub fn search_items_glob_partition(
        &self,
        attrs: &HashMap<String, String>,
    ) -> Result<(Vec<String>, Vec<String>), FdoError> {
        let patterns: Vec<_> = attrs
            .iter()
            .map(|(key, pattern)| (key.as_str(), WildMatch::new(pattern)))
            .collect();
        let cache = self.cache.items.lock().map_err(|_| {
            map_provider_error(ProviderError::Unavailable(
                "items lock poisoned".to_string(),
            ))
        })?;

        Ok(partition_by_glob(cache.iter(), &patterns))
    }

    /// Insert a newly created item into the cache and register the
    /// corresponding D-Bus object so the item is immediately visible to
    /// `SearchItems` / `GetSecret` without waiting for the next background
    /// rebuild.
    pub(crate) async fn insert_created_item(
        self: &Arc<Self>,
        path: &str,
        meta: ItemMeta,
    ) -> Result<(), FdoError> {
        // 1. Insert into the items cache.
        self.edit_inventory(|inventory, items| {
            inventory.upsert(meta.clone());
            items.insert(path.to_string(), meta.clone());
            Some(meta.provider_id.clone())
        });
        // Existing objects read live metadata, so replacement does not need
        // to remove and recreate an object that clients may be using.
        self.register_current_items().await?;
        Ok(())
    }

    /// Patch the cached metadata for an existing item after an `UpdateItem`
    /// call so that searches reflect changes immediately.
    ///
    /// Only non-`None` fields are applied.  The `rosec:type` attribute is
    /// stamped when `item_type` is provided, mirroring the provider-level
    /// stamping done inside `LocalVault::update_item`.
    pub(crate) fn patch_cached_item(
        &self,
        path: &str,
        label: Option<&str>,
        item_type: Option<&ItemType>,
        attributes: Option<&HashMap<String, String>>,
    ) {
        let patch = |meta: &mut ItemMeta| {
            if let Some(l) = label {
                meta.label = l.to_string();
            }
            if let Some(attrs) = attributes {
                meta.attributes = attrs.clone();
                // Re-stamp provider since caller-supplied attributes won't
                // include reserved attrs.
                meta.attributes
                    .entry(ATTR_PROVIDER.to_string())
                    .or_insert_with(|| meta.provider_id.clone());
            }
            if let Some(it) = item_type {
                meta.attributes
                    .insert(ATTR_TYPE.to_string(), it.to_string());
            }
            meta.modified = Some(std::time::SystemTime::now());
        };

        self.edit_inventory(|inventory, items| {
            if let Some(meta) = items.get_mut(path) {
                patch(meta);
                inventory.upsert(meta.clone());
                Some(meta.provider_id.clone())
            } else {
                None
            }
        });
    }

    /// Remove a deleted item from the cache so it disappears from
    /// `SearchItems` immediately.
    pub(crate) fn remove_deleted_item(&self, path: &str) {
        self.edit_inventory(|inventory, items| {
            if let Some(meta) = items.remove(path) {
                inventory.remove(&meta.provider_id, &meta.id);
                Some(meta.provider_id)
            } else {
                None
            }
        });
    }

    /// Mark all items belonging to a specific provider as locked.
    ///
    /// Called when a provider transitions to the locked state (auto-lock,
    /// manual lock, etc.).  Does NOT remove items — they remain queryable
    /// via `SearchItems` and friends, just in the `locked` partition.
    pub fn mark_provider_locked_in_cache(&self, provider_id: &str) {
        self.set_cached_lock(Some(provider_id), true);
    }

    /// Mark every cached item as locked.
    ///
    /// Called during `auto_lock` / `Lock` when all providers are locked at once.
    fn mark_all_locked_in_cache(&self) {
        self.set_cached_lock(None, true);
    }

    /// Returns true if the provider is currently within its quarantine window.
    pub fn is_provider_quarantined(&self, provider_id: &str) -> bool {
        let Ok(map) = self.provider_health.lock() else {
            return false;
        };
        match map.get(provider_id).and_then(|h| h.quarantine_until) {
            Some(until) => std::time::Instant::now() < until,
            None => false,
        }
    }

    /// Reset failure count and clear any quarantine for the given provider.
    pub fn record_provider_success(&self, provider_id: &str) {
        if let Ok(mut map) = self.provider_health.lock()
            && let Some(h) = map.get_mut(provider_id)
            && (h.failures > 0 || h.quarantine_until.is_some())
        {
            h.failures = 0;
            h.quarantine_until = None;
            debug!(provider = %provider_id, "circuit-breaker: provider healthy again");
        }
    }

    /// Increment failure count for the provider.  Once the count reaches
    /// [`QUARANTINE_THRESHOLD`], set a quarantine window with exponential
    /// backoff capped at [`QUARANTINE_MAX_SECS`].
    pub fn record_provider_failure(&self, provider_id: &str) {
        let Ok(mut map) = self.provider_health.lock() else {
            return;
        };
        let h = map.entry(provider_id.to_string()).or_default();
        h.failures = h.failures.saturating_add(1);
        if h.failures >= QUARANTINE_THRESHOLD {
            let shift = (h.failures - QUARANTINE_THRESHOLD).min(5);
            let secs = (30u64 << shift).min(QUARANTINE_MAX_SECS);
            let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
            h.quarantine_until = Some(until);
            warn!(
                provider = %provider_id,
                failures = h.failures,
                quarantine_secs = secs,
                "circuit-breaker: provider quarantined",
            );
        }
    }

    /// Flip every cached item belonging to `provider_id` to `locked = false`.
    ///
    /// Mirror of [`mark_provider_locked_in_cache`].  Called from
    /// [`mark_provider_unlocked`] so the cache stops reporting items as
    /// locked the instant their provider unlocks — otherwise `Item.GetSecret`
    /// keeps returning `IsLocked` until the next periodic cache rebuild,
    /// which libsecret clients (e.g. Chromium safe storage) interpret as
    /// "secret not loadable" and react to by regenerating and overwriting.
    pub fn mark_provider_unlocked_in_cache(&self, provider_id: &str) {
        self.set_cached_lock(Some(provider_id), false);
    }

    /// Resolve item paths or search by attributes.
    /// Dispatches to Tokio so that cache/unlock futures run on the Tokio reactor.
    pub async fn resolve_items(
        self: &Arc<Self>,
        attributes: Option<HashMap<String, String>>,
        item_paths: Option<&[String]>,
    ) -> Result<Vec<(String, ItemMeta)>, FdoError> {
        // Path lookup is synchronous — no Tokio needed.
        if let Some(item_paths) = item_paths {
            let state_items = self.cache.items.lock().map_err(|_| {
                map_provider_error(ProviderError::Unavailable(
                    "items lock poisoned".to_string(),
                ))
            })?;
            return Ok(item_paths
                .iter()
                .filter_map(|path| {
                    let item = state_items.get(path)?;
                    Some((path.clone(), item.clone()))
                })
                .collect());
        }

        // Attribute search or full listing needs cache access — run on Tokio.
        let has_attrs = attributes.is_some();
        let this = Arc::clone(self);
        let entries = self
            .tokio_handle
            .spawn(async move {
                if has_attrs {
                    this.rebuild_cache_inner().await
                } else {
                    this.ensure_cache_inner().await
                }
            })
            .await
            .map_err(|e| FdoError::Failed(format!("resolve task panicked: {e}")))??;

        if let Some(attrs) = attributes {
            let matches = metadata_matcher(&attrs);
            Ok(entries
                .into_iter()
                .filter(|(_, item)| matches(item))
                .collect())
        } else {
            Ok(entries)
        }
    }

    /// Return (or lazily create) the per-provider `tokio::sync::Mutex` used to
    /// coalesce concurrent sync operations.
    ///
    /// Two sync callers for the same provider share a mutex and retry state.
    /// An `await` caller serialises behind the in-flight sync; a `try_lock`
    /// caller (background timer, SignalR nudge) skips without redundant work.
    fn sync_mutex_for(&self, provider_id: &str) -> Arc<tokio::sync::Mutex<SyncBackoff>> {
        self.locks.sync_mutex_for(provider_id)
    }

    /// Apply retry policy while the sync guard is held, before converting the
    /// typed provider error to a D-Bus error. All triggers share this path.
    async fn sync_failed(
        &self,
        provider: &Arc<dyn Provider>,
        retry: &mut SyncBackoff,
        error: ProviderError,
    ) -> FdoError {
        if provider.capabilities().contains(&Capability::Sync)
            || !matches!(error.kind(), ProviderError::NotSupported)
        {
            self.registry
                .set_sync_diagnostic(provider, Some(error.status_reason()));
        }
        let auth_failed = matches!(error.kind(), ProviderError::AuthFailed);
        let delay = retry.failed(Instant::now(), auth_failed);
        if auth_failed {
            warn!(
                provider = provider.id(),
                "sync credentials rejected; locking provider until re-unlock"
            );
            match provider.lock().await {
                Ok(()) => {
                    if self
                        .provider_by_id(provider.id())
                        .is_some_and(|current| Arc::ptr_eq(&current, provider))
                    {
                        self.clear_provider_unlocked(provider.id());
                        self.mark_provider_locked_in_cache(provider.id());
                    }
                }
                Err(error) => {
                    tracing::error!(provider = provider.id(), %error,
                        "failed to lock provider after credential rejection; automatic retries remain disabled");
                }
            }
        } else {
            debug!(
                provider = provider.id(),
                retry_after_secs = delay.as_secs(),
                "sync failed; automatic attempts delayed"
            );
        }
        match error {
            ProviderError::NotSupported => {
                FdoError::NotSupported(Capability::Sync.unsupported_message(provider.id()))
            }
            other => map_provider_error(other),
        }
    }

    /// Sync a specific provider against the remote server, then rebuild the cache.
    ///
    /// Uses a per-provider mutex to coalesce concurrent calls:
    /// - The caller **awaits** the lock, so if another sync is already running
    ///   it blocks until that one finishes before attempting the requested sync.
    /// - Background callers (timer, SignalR) should use `try_sync_provider`
    ///   instead to skip rather than wait.
    ///
    /// Dispatches to Tokio so that network and cache futures run on the Tokio reactor.
    /// Manual requests bypass the automatic retry delay; success resets it.
    pub async fn sync_provider(self: &Arc<Self>, provider_id: &str) -> Result<u32, FdoError> {
        let provider = self
            .provider_by_id(provider_id)
            .ok_or_else(|| FdoError::Failed(format!("provider '{provider_id}' not found")))?;

        let sync_mtx = self.sync_mutex_for(provider_id);
        // Await acquisition here, then move the owned guard into the spawned
        // task so it is held for the full sync+rebuild duration.
        let sync_guard = sync_mtx.lock_owned().await;
        let this = Arc::clone(self);
        let provider_id = provider_id.to_string();
        self.tokio_handle
            .spawn(async move {
                let mut sync_guard = sync_guard; // held until task completes
                this.ensure_provider_unlocked(&provider_id).await?;
                sync_guard.observe_unlock(this.locks.provider_unlocked_at(&provider_id));
                if let Err(error) = provider.sync().await {
                    return Err(this.sync_failed(&provider, &mut sync_guard, error).await);
                }
                sync_guard.succeeded();
                this.registry.set_sync_diagnostic(&provider, None);
                this.refresh_cache_inner().await?;
                // Count only items belonging to this provider without copying metadata.
                let count = this
                    .cache
                    .items
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .values()
                    .filter(|meta| meta.provider_id == provider_id)
                    .count() as u32;
                Ok(count)
            })
            .await
            .map_err(|e| FdoError::Failed(format!("sync task panicked: {e}")))?
    }

    /// Attempt a background sync for a specific provider, skipping if one is
    /// already in progress, locked, or waiting for its retry cooldown.
    ///
    /// Intended for callers that have nothing to gain from waiting — the
    /// background refresh timer and the SignalR notification handler.  If a
    /// sync is already running the in-flight result will be fresh enough; no
    /// duplicate HTTP request is issued.
    ///
    /// Returns `true` on sync success, `false` when skipped. Temporary failures
    /// back off for 30 seconds, doubling up to 5 minutes. Authentication failures
    /// disable automatic retries until a fresh unlock or successful manual sync.
    pub async fn try_sync_provider(self: &Arc<Self>, provider_id: &str) -> Result<bool, FdoError> {
        self.try_sync_provider_inner(provider_id, false).await
    }

    /// A manual refresh is best effort. Each provider still owns its retry
    /// gate and publishes only through the serialized inventory refresh.
    pub(crate) async fn sync_unlocked_providers(self: &Arc<Self>) {
        use futures_util::StreamExt as _;

        futures_util::stream::iter(self.providers_ordered())
            .for_each_concurrent(
                PROVIDER_REFRESH_CONCURRENCY,
                |provider: Arc<dyn Provider>| async move {
                    if !provider.capabilities().contains(&Capability::Sync)
                        || !provider.status().await.is_ok_and(|status| !status.locked)
                        || !self.provider_is_current(provider.id(), &provider)
                    {
                        return;
                    }
                    let id = provider.id().to_owned();
                    if let Err(e) = self.try_sync_provider_instance(provider, false).await {
                        warn!(provider = %id, "Refresh: background sync failed: {e}");
                    }
                },
            )
            .await;
    }

    /// Run one scheduling tick. Keep status and sync in the same bounded
    /// future so a busy provider cannot delay other providers' eligibility checks.
    pub async fn check_due_providers(
        self: &Arc<Self>,
        last_checked: &HashMap<String, Instant>,
        tick_secs: u64,
    ) -> Vec<ScheduledCheck> {
        let config = self.live_config();
        let base_interval = config.service.refresh_interval_secs.unwrap_or(60);
        let mut checks = Vec::new();
        for provider in self.providers_ordered() {
            if !provider.capabilities().contains(&Capability::Sync) {
                continue;
            }
            let config = &config;
            checks.push(async move {
                let id = provider.id();
                let status = match provider.status().await {
                    Ok(status) => status,
                    Err(e) => {
                        debug!(provider = %id, error = %e, "status check failed, skipping");
                        return None;
                    }
                };
                if !self.provider_is_current(id, &provider) {
                    return None;
                }
                if status.locked {
                    return Some(ScheduledCheck::Locked(id.to_owned()));
                }
                let fraction = if status.cached {
                    config
                        .provider
                        .iter()
                        .find(|entry| entry.id == id)
                        .map_or(0.2, |entry| entry.effective_cache_sync_modifier())
                } else {
                    1.0
                };
                let interval = (base_interval as f64 * fraction)
                    .ceil()
                    .max(tick_secs as f64) as u64;
                let started = Instant::now();
                if last_checked
                    .get(id)
                    .is_some_and(|&last| started.duration_since(last).as_secs() < interval)
                {
                    return None;
                }
                if status.cached {
                    debug!(provider = %id, effective_interval_secs = interval,
                        "background: provider cached, using accelerated sync interval");
                }
                let provider_id = id.to_owned();
                let result = self.try_sync_provider_instance(provider, true).await;
                Some(ScheduledCheck::Attempted {
                    provider_id,
                    started,
                    cached: status.cached,
                    result,
                })
            });
        }
        provider_batch(checks).await.flatten().collect()
    }

    /// Scheduled variant of `try_sync_provider`: check for remote changes
    /// under the same mutex and cooldown before deciding whether to sync.
    pub async fn check_and_sync_provider(
        self: &Arc<Self>,
        provider_id: &str,
    ) -> Result<bool, FdoError> {
        self.try_sync_provider_inner(provider_id, true).await
    }

    async fn try_sync_provider_inner(
        self: &Arc<Self>,
        provider_id: &str,
        check_remote: bool,
    ) -> Result<bool, FdoError> {
        let provider = self
            .provider_by_id(provider_id)
            .ok_or_else(|| FdoError::Failed(format!("provider '{provider_id}' not found")))?;

        self.try_sync_provider_instance(provider, check_remote)
            .await
    }

    pub(crate) async fn try_sync_provider_instance(
        self: &Arc<Self>,
        provider: Arc<dyn Provider>,
        check_remote: bool,
    ) -> Result<bool, FdoError> {
        let provider_id = provider.id();
        let sync_mtx = self.sync_mutex_for(provider_id);

        // Non-blocking: attempt to acquire the guard here, then move it into
        // the spawned task.  The guard is held for the full sync+rebuild
        // duration so no concurrent caller can slip in between.
        let sync_guard = match sync_mtx.try_lock_owned() {
            Ok(g) => g,
            Err(_) => {
                tracing::debug!(provider = %provider_id, "sync already in progress, skipping");
                return Ok(false);
            }
        };

        let this = Arc::clone(self);
        let provider_id = provider_id.to_string();
        self.tokio_handle
            .spawn(async move {
                let mut sync_guard = sync_guard; // held until task completes
                sync_guard.observe_unlock(this.locks.provider_unlocked_at(&provider_id));
                if !sync_guard.ready(Instant::now()) {
                    return Ok(false);
                }
                let status = match provider.status().await {
                    Ok(status) => status,
                    Err(error) => {
                        return Err(this.sync_failed(&provider, &mut sync_guard, error).await);
                    }
                };
                if status.locked {
                    return Ok(false);
                }
                if check_remote {
                    match provider.check_remote_changed().await {
                        Ok(false)
                            if !status.cached
                                && !sync_guard.has_failures()
                                && this.registry.sync_diagnostic(&provider).is_none() =>
                        {
                            return Ok(false);
                        }
                        Ok(_) => {}
                        Err(error) => {
                            return Err(this.sync_failed(&provider, &mut sync_guard, error).await);
                        }
                    }
                }
                if let Err(error) = provider.sync().await {
                    return Err(this.sync_failed(&provider, &mut sync_guard, error).await);
                }
                sync_guard.succeeded();
                this.registry.set_sync_diagnostic(&provider, None);
                this.refresh_cache_inner().await?;
                Ok(true)
            })
            .await
            .map_err(|e| FdoError::Failed(format!("sync task panicked: {e}")))?
    }

    /// Ensure a *single* provider is unlocked.
    ///
    /// All providers require interactive unlock — returns a `locked::<id>`
    /// sentinel if the provider is locked so the CLI can prompt the user and
    /// call `AuthProvider`.
    async fn ensure_provider_unlocked(&self, provider_id: &str) -> Result<(), FdoError> {
        let provider = self
            .provider_by_id(provider_id)
            .ok_or_else(|| FdoError::Failed(format!("provider '{provider_id}' not found")))?;

        let status = provider.status().await.map_err(map_provider_error)?;
        if !status.locked {
            return Ok(());
        }

        tracing::debug!(provider = %provider_id, "provider is locked; client must call AuthProvider");
        Err(FdoError::Failed(format!("locked::{provider_id}")))
    }

    /// Rebuild the item cache from in-memory provider state.
    /// Dispatches to Tokio so that unlock and list futures run on the Tokio reactor.
    pub async fn rebuild_cache(self: &Arc<Self>) -> Result<Vec<(String, ItemMeta)>, FdoError> {
        let this = Arc::clone(self);
        self.tokio_handle
            .spawn(async move { this.rebuild_cache_inner().await })
            .await
            .map_err(|e| FdoError::Failed(format!("cache rebuild task panicked: {e}")))?
    }

    /// Refresh the inventory without cloning it for callers that only need a count.
    pub async fn refresh_cache(self: &Arc<Self>) -> Result<usize, FdoError> {
        let this = Arc::clone(self);
        self.tokio_handle
            .spawn(async move { this.refresh_cache_inner().await })
            .await
            .map_err(|e| FdoError::Failed(format!("cache refresh task panicked: {e}")))?
    }

    pub(crate) async fn ensure_cache_inner(
        self: &Arc<Self>,
    ) -> Result<Vec<(String, ItemMeta)>, FdoError> {
        let has_items = self
            .cache
            .items
            .lock()
            .map_err(|_| {
                map_provider_error(ProviderError::Unavailable(
                    "items lock poisoned".to_string(),
                ))
            })
            .map(|g| !g.is_empty())?;

        if has_items {
            if self.should_rebuild_cache().unwrap_or(false) {
                return self.rebuild_cache_inner().await;
            }
            let state_items = self.cache.items.lock().map_err(|_| {
                map_provider_error(ProviderError::Unavailable(
                    "items lock poisoned".to_string(),
                ))
            })?;
            return Ok(state_items
                .iter()
                .map(|(path, item)| (path.clone(), item.clone()))
                .collect());
        }

        // First-time population: attempt to unlock interactive providers so the
        // initial cache contains as many items as possible.
        self.ensure_unlocked_inner().await?;
        self.rebuild_cache_inner().await
    }

    pub(crate) async fn rebuild_cache_inner(
        self: &Arc<Self>,
    ) -> Result<Vec<(String, ItemMeta)>, FdoError> {
        self.refresh_cache_inner().await?;
        Ok(self
            .cache
            .items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(path, meta)| (path.clone(), meta.clone()))
            .collect())
    }

    async fn refresh_cache_inner(self: &Arc<Self>) -> Result<usize, FdoError> {
        let _refresh = self.events.refresh_guard().await;
        let original = self.events.begin_refresh();
        let mut epoch = original;
        for attempt in 0..2 {
            let outcomes = self.fetch_entries(self.providers_ordered()).await?;
            if self.commit_cache_refresh(epoch, outcomes) {
                self.register_current_items().await?;
                self.update_cache_time()?;
                break;
            }
            let Some(next) = self.events.retry_refresh(original) else {
                // Return the state published by the superseding mutation.
                break;
            };
            if attempt == 1 {
                return Err(FdoError::Failed(
                    "Inventory changed during full refresh".into(),
                ));
            }
            epoch = next;
        }
        Ok(self
            .cache
            .items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len())
    }

    pub(crate) async fn refresh_provider_inventory(
        self: &Arc<Self>,
        provider: &Arc<dyn Provider>,
    ) -> Result<(), FdoError> {
        // The epoch rejects stale results without waiting for a full refresh.
        let original = self.events.begin_refresh();
        let mut epoch = original;
        for _ in 0..2 {
            if !self.provider_is_current(provider.id(), provider) {
                return Err(FdoError::Failed(
                    "Provider was replaced during refresh".into(),
                ));
            }
            let outcomes = self.fetch_entries([Arc::clone(provider)]).await?;
            if self.commit_cache_refresh(epoch, outcomes) {
                return self.register_current_items().await;
            }
            let Some(next) = self.events.retry_refresh(original) else {
                break;
            };
            epoch = next;
        }
        Err(FdoError::Failed(
            "Inventory changed during provider refresh".into(),
        ))
    }

    fn commit_cache_refresh(&self, epoch: u64, outcomes: Vec<(String, RefreshOutcome)>) -> bool {
        self.events.commit_refresh(epoch, outcomes, |inventory| {
            if self.collections().legacy {
                self.router
                    .dedup(inventory.items(), &self.registry.order_snapshot())
            } else {
                // Global deduplication could hide the only copy visible in another collection.
                inventory.items()
            }
        })
    }

    async fn fetch_entries(
        &self,
        providers: impl IntoIterator<Item = Arc<dyn Provider>>,
    ) -> Result<Vec<(String, RefreshOutcome)>, FdoError> {
        let fetches: Vec<_> = providers
            .into_iter()
            .map(|provider| self.fetch_provider_entries(provider))
            .collect();
        provider_batch(fetches).await.collect()
    }

    async fn fetch_provider_entries(
        &self,
        provider: Arc<dyn Provider>,
    ) -> Result<(String, RefreshOutcome), FdoError> {
        let bid = provider.id().to_string();
        // Honour the circuit breaker: a provider with repeated failures
        // is skipped until its quarantine window elapses, sparing the
        // rebuild loop from spamming the same dead plugin.
        if self.is_provider_quarantined(&bid) {
            debug!(provider = %bid, "skipping quarantined provider during cache fetch");
            return Ok((bid, RefreshOutcome::Unavailable));
        }
        let result = self
            .run_on_tokio({
                let p = Arc::clone(&provider);
                async move { p.list_items().await }
            })
            .await?;
        let fetched = match result {
            Ok(items) => {
                self.record_provider_success(&bid);
                items
            }
            Err(error) if matches!(error.kind(), ProviderError::Locked) => {
                // Locked is a normal state, not a fault — reset the
                // health counter so a previously-failing provider that
                // is now just locked doesn't stay quarantined.
                self.record_provider_success(&bid);
                debug!(provider = %bid, "skipping locked provider during cache fetch");
                return Ok((bid, RefreshOutcome::Locked));
            }
            // Any other per-provider failure (e.g. wasm guest returning
            // Unavailable when its backing file is missing/locked) must
            // not kill the whole rebuild — otherwise one misbehaving
            // provider blocks every other provider's items from reaching
            // the cache, and clients see empty SearchItems and react by
            // regenerating their own keys.
            Err(e) => {
                warn!(provider = %bid, error = %e, "provider failed during cache fetch — skipping");
                self.record_provider_failure(&bid);
                return Ok((bid, RefreshOutcome::Unavailable));
            }
        };
        // Tag each item with its provider_id and optional collection label.
        let collection_label = self.registry.collection_label(&bid);
        // Passkey-backed items get a derived `rosec:passkey=true` marker, so
        // `search rosec:passkey=true` surfaces passkeys uniformly across
        // providers — including login-typed items (e.g. a Bitwarden cipher
        // that embeds one). The authoritative set comes from the provider's
        // list_fido2_credentials, keyed by the owning item id.
        let passkey_item_ids: std::collections::HashSet<String> =
            if provider.capabilities().contains(&Capability::Fido2) {
                match self
                    .run_on_tokio({
                        let p = Arc::clone(&provider);
                        async move { p.list_fido2_credentials().await }
                    })
                    .await
                {
                    Ok(Ok(creds)) => creds.into_iter().map(|c| c.item_id).collect(),
                    _ => std::collections::HashSet::new(),
                }
            } else {
                std::collections::HashSet::new()
            };
        let tagged: Vec<ItemMeta> = fetched
            .into_iter()
            .enumerate()
            .map(|(idx, mut item)| {
                item.provider_id = bid.clone();
                if item.id.is_empty() {
                    item.id = format!("auto-{idx}");
                }
                // Stamp provider identity so clients can see where items
                // came from and filter by provider in searches.
                item.attributes
                    .entry(ATTR_PROVIDER.to_string())
                    .or_insert_with(|| item.provider_id.clone());
                // Stamp collection label if configured and not already set
                // by the provider itself.
                if let Some(col) = &collection_label {
                    item.attributes
                        .entry("collection".to_string())
                        .or_insert_with(|| col.clone());
                }
                if passkey_item_ids.contains(&item.id) {
                    item.attributes
                        .insert("rosec:passkey".to_string(), "true".to_string());
                }
                item
            })
            .collect();
        Ok((bid, RefreshOutcome::Complete(tagged)))
    }

    fn should_rebuild_cache(&self) -> Result<bool, FdoError> {
        let last_sync = self.cache.last_sync.lock().map_err(|_| {
            map_provider_error(ProviderError::Unavailable("sync lock poisoned".to_string()))
        })?;
        if let Some(last_sync) = *last_sync {
            Ok(is_stale(last_sync, 1))
        } else {
            Ok(true)
        }
    }

    fn update_cache_time(&self) -> Result<(), FdoError> {
        let mut last_sync = self.cache.last_sync.lock().map_err(|_| {
            map_provider_error(ProviderError::Unavailable("sync lock poisoned".to_string()))
        })?;
        *last_sync = Some(SystemTime::now());
        Ok(())
    }

    fn prepare_object_bus(&self, conn: &Connection) {
        let identity = (
            conn.server_guid().to_string(),
            conn.unique_name()
                .map(ToString::to_string)
                .unwrap_or_default(),
        );
        let mut bus = self
            .cache
            .object_bus
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if bus.as_ref() != Some(&identity) {
            self.cache
                .registered_items
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.cache
                .registered_sources
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            *bus = Some(identity);
        }
    }

    pub(crate) async fn register_current_items(self: &Arc<Self>) -> Result<(), FdoError> {
        let _objects = self.object_lock.lock().await;
        let conn = self.conn();
        self.prepare_object_bus(&conn);
        // Never register a caller's earlier snapshot after a concurrent delete.
        let (_, snapshot) = self.change_snapshot();
        self.register_items_inner(&conn, &snapshot).await
    }

    async fn register_items_inner(
        self: &Arc<Self>,
        conn: &Connection,
        entries: &[ItemMeta],
    ) -> Result<(), FdoError> {
        let server = conn.object_server();
        for item in entries {
            let path = self.item_path(&item.provider_id, &item.id);
            let Some(provider) = self.provider_by_id(&item.provider_id) else {
                continue;
            };
            let registered = self
                .cache
                .registered_items
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&path);
            let same_source = self
                .cache
                .registered_sources
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&path)
                .is_some_and(|old| old.ptr_eq(&Arc::downgrade(&provider)));
            if registered && same_source {
                continue;
            }
            if registered {
                match server.remove::<SecretItem, _>(path.as_str()).await {
                    Ok(_) | Err(zbus::Error::InterfaceNotFound) => {}
                    Err(e) => return Err(map_zbus_error(e)),
                }
            }
            let source = Arc::downgrade(&provider);
            let state = ItemState {
                meta: item.clone(),
                path: path.clone(),
                provider,
                sessions: Arc::clone(&self.sessions),
                return_attr_patterns: self.return_attr_patterns(&item.provider_id),
                tokio_handle: self.tokio_handle.clone(),
                items_cache: Arc::clone(&self.cache.items),
                service_state: Arc::clone(self),
            };
            server
                .at(path.as_str(), SecretItem::new(state))
                .await
                .map_err(map_zbus_error)?;
            self.cache
                .registered_items
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(path.clone());
            self.cache
                .registered_sources
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(path, source);
        }
        Ok(())
    }

    /// Use one connection for registration, deletion and notification even if
    /// migration swaps the active connection while this operation is suspended.
    pub(crate) async fn reconcile_item_objects(
        self: &Arc<Self>,
    ) -> Result<(Connection, u64, Vec<ItemMeta>), FdoError> {
        let _objects = self.object_lock.lock().await;
        let conn = self.conn();
        self.prepare_object_bus(&conn);
        let (revision, snapshot) = self.change_snapshot();
        self.register_items_inner(&conn, &snapshot).await?;
        let current: HashSet<_> = snapshot
            .iter()
            .map(|meta| self.item_path(&meta.provider_id, &meta.id))
            .collect();
        let removed: Vec<_> = self
            .cache
            .registered_items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|path| !current.contains(*path))
            .cloned()
            .collect();
        for path in removed {
            match conn
                .object_server()
                .remove::<SecretItem, _>(path.as_str())
                .await
            {
                Ok(_) | Err(zbus::Error::InterfaceNotFound) => {}
                Err(e) => return Err(map_zbus_error(e)),
            }
            self.cache
                .registered_items
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&path);
            self.cache
                .registered_sources
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&path);
        }
        Ok((conn, revision, snapshot))
    }

    pub(crate) fn wake_change_adapter(&self) {
        self.events.wake();
    }

    #[cfg(test)]
    pub(crate) fn ensure_session(&self, session: &str) -> Result<(), FdoError> {
        self.sessions.validate(session).map_err(map_provider_error)
    }
}

/// Information about the D-Bus caller that triggered a prompt.
///
/// Resolved from the caller's unique bus name via the D-Bus daemon's
/// `GetConnectionUnixProcessID` and `/proc/<pid>/comm` + `/proc/<pid>/exe`.
#[derive(Debug, Clone)]
pub struct CallerInfo {
    /// Short process name (from `/proc/<pid>/comm`).
    pub name: String,
    /// Process ID.
    pub pid: u32,
    /// Full executable path (from `/proc/<pid>/exe` readlink).
    pub path: String,
}

// PromptEnv, resolve_prompt_binary, and discover_display_env_from_systemd
// have been extracted into `crate::prompt_env`. The method
// `ServiceState::resolve_prompt_env` is the only remaining caller of any
// of them and now delegates to the new module.
use crate::prompt_env::PromptEnv;

/// Build the JSON request payload that `rosec-prompt` expects on stdin.
///
/// Includes enough context for the prompt to display a useful title and
/// theme, but deliberately excludes the field values (those come back).
fn build_prompt_json(
    provider_id: String,
    label: &str,
    cfg: &PromptConfig,
    caller: Option<CallerInfo>,
) -> String {
    use serde_json::{Value, json};
    let theme = serde_json::to_value(&cfg.theme).unwrap_or_default();
    let info = caller
        .map(|c| format_caller_info(&cfg.info_format, &c))
        .unwrap_or_default();
    let req: Value = json!({
        "title": label,
        "message": "",
        "hint": "",
        "provider": provider_id,
        "confirm_label": "Unlock",
        "cancel_label": "Cancel",
        "fields": [
            {
                "id": "password",
                "label": "Master Password",
                "kind": "password",
                "placeholder": "",
            }
        ],
        "info": info,
        "theme": theme,
    });
    req.to_string()
}

/// Expand `{name}`, `{pid}`, `{path}` placeholders in the caller format string.
fn format_caller_info(fmt: &str, caller: &CallerInfo) -> String {
    if fmt.is_empty() {
        return String::new();
    }
    fmt.replace("{name}", &caller.name)
        .replace("{pid}", &caller.pid.to_string())
        .replace("{path}", &caller.path)
}

/// Build a JSON request payload for `rosec-prompt` with caller-specified fields.
///
/// This is used by the 2FA prompt flow where the fields are dynamic (method
/// selector, TOTP code) rather than the fixed single password field.
fn build_prompt_fields_json(
    title: &str,
    message: &str,
    fields: &[serde_json::Value],
    cfg: &PromptConfig,
    caller: Option<CallerInfo>,
    actions: PromptActions<'_>,
) -> String {
    use serde_json::{Value, json};
    let theme = serde_json::to_value(&cfg.theme).unwrap_or_default();
    // Unattributed, a dialog summoned over D-Bus is indistinguishable from one
    // the user started.
    let info = caller
        .map(|c| format_caller_info(&cfg.info_format, &c))
        .unwrap_or_default();
    let (confirm, cancel) = match actions {
        PromptActions::Standard => ("Submit", "Cancel"),
        PromptActions::Fields { confirm, cancel } => (confirm, cancel),
        PromptActions::Notice => ("Done", ""),
    };
    let req: Value = json!({
        "title": title,
        "message": message,
        "hint": "",
        "info": info,
        "provider": "",
        "confirm_label": confirm,
        "cancel_label": cancel,
        "allow_skip": matches!(actions, PromptActions::Fields { .. }),
        "notice_mode": matches!(actions, PromptActions::Notice),
        // Older helpers already understand zero-field confirmation dialogs.
        "confirm_mode": matches!(actions, PromptActions::Notice),
        "fields": fields,
        "theme": theme,
    });
    req.to_string()
}

pub(crate) fn require_capability(provider: &dyn Provider, cap: Capability) -> Result<(), FdoError> {
    rosec_core::require(provider, cap)
        .map_err(|_| FdoError::NotSupported(cap.unsupported_message(provider.id())))
}

pub(crate) fn map_provider_error(err: ProviderError) -> FdoError {
    match err {
        ProviderError::Detailed(ref diagnostic) => match err.kind() {
            ProviderError::NotSupported => FdoError::NotSupported(diagnostic.to_string()),
            // Old callers use exact sentinels to continue authentication.
            ProviderError::RegistrationRequired => FdoError::Failed("registration_required".into()),
            ProviderError::TwoFactorRequired { .. } => {
                FdoError::Failed("two_factor_required".into())
            }
            _ => FdoError::Failed(diagnostic.to_string()),
        },
        ProviderError::Locked => FdoError::Failed("locked".to_string()),
        ProviderError::NotFound => FdoError::Failed("not found".to_string()),
        ProviderError::NotSupported => FdoError::NotSupported("not supported".to_string()),
        // Unavailable carries a reason string already intended for callers
        // (e.g. "provider locked", "network unreachable") — pass it through.
        ProviderError::Unavailable(reason) => FdoError::Failed(reason),
        error @ (ProviderError::OfflineCacheExpired { .. }
        | ProviderError::LocalUnlockSuspended) => FdoError::Failed(error.to_string()),
        // Sentinel string detected by the CLI to trigger the registration retry flow.
        ProviderError::RegistrationRequired => {
            FdoError::Failed("registration_required".to_string())
        }
        // Wrong password/passphrase — the provider has stored credentials but
        // the provided password produced a wrong decryption key.  The unlock
        // sweep should re-prompt individually rather than entering registration.
        ProviderError::AuthFailed => FdoError::Failed("auth_failed".to_string()),
        // Two-factor authentication required.  The D-Bus wire only carries a
        // sentinel string; callers that need the methods list should use
        // `try_auth_provider` which returns the typed `ProviderError`.
        ProviderError::TwoFactorRequired { .. } => {
            FdoError::Failed("two_factor_required".to_string())
        }
        // Item already exists (for create with replace=false).
        ProviderError::AlreadyExists => FdoError::Failed("already exists".to_string()),
        // Invalid input (validation failed).
        ProviderError::InvalidInput(reason) => FdoError::Failed(reason.to_string()),
        // Other/internal errors: log the full chain server-side.  Extract a
        // user-facing hint for common failure classes (TLS, DNS, connection)
        // while keeping internal details (cipher UUIDs, HTTP bodies, paths)
        // off the D-Bus wire.
        ProviderError::Other(err) => {
            warn!(error = %err, "internal provider error");
            FdoError::Failed(user_facing_hint(&err))
        }
    }
}

/// Extract a user-facing hint from an `anyhow::Error` for common failure
/// classes (TLS, DNS, connection).  Internal details (cipher UUIDs, HTTP
/// bodies, stack traces) are kept out; the full chain is already logged
/// server-side.
pub(crate) fn user_facing_hint(err: &anyhow::Error) -> String {
    let msg = err.to_string();
    if msg.contains("invalid peer certificate") || msg.contains("certificate") {
        let reason = extract_cert_reason(&msg);
        if let Some(r) = reason {
            format!(
                "TLS certificate rejected ({r}). \
                 Check tls_mode and that your CA is in the system trust store."
            )
        } else {
            "TLS certificate rejected. \
             Check tls_mode and that your CA is in the system trust store."
                .to_string()
        }
    } else if msg.contains("dns") || msg.contains("resolve") {
        "DNS resolution failed — is the server hostname correct?".to_string()
    } else if msg.contains("connection refused") || msg.contains("Connection refused") {
        "connection refused — is the server running?".to_string()
    } else {
        "provider error — see journal for details".to_string()
    }
}

/// Extract the specific certificate rejection reason from an error message.
///
/// Looks for patterns like `invalid peer certificate: UnknownIssuer` or
/// `CaUsedAsEndEntity` in the (possibly nested) error chain.
fn extract_cert_reason(msg: &str) -> Option<&str> {
    // rustls error patterns: "invalid peer certificate: <Reason>"
    if let Some(idx) = msg.find("invalid peer certificate: ") {
        let start = idx + "invalid peer certificate: ".len();
        // Take until end of line, next whitespace-heavy boundary, or end of string.
        let rest = &msg[start..];
        let end = rest.find(['\n', ')', ';']).unwrap_or(rest.len());
        let reason = rest[..end].trim();
        if !reason.is_empty() {
            return Some(reason);
        }
    }
    // rustls_platform_verifier pattern
    if msg.contains("CaUsedAsEndEntity") {
        return Some("CaUsedAsEndEntity — a CA certificate cannot be used as a server certificate");
    }
    None
}

/// Map `ProviderError` to `SecretServiceError` with spec-correct `IsLocked`.
///
/// Use this instead of [`map_provider_error`] in D-Bus interface methods on
/// `Item` and `Collection` where the Secret Service spec requires the
/// `org.freedesktop.Secret.Error.IsLocked` error type.
pub(crate) fn map_provider_error_ss(err: ProviderError) -> crate::error::SecretServiceError {
    use crate::error::SecretServiceError;
    match err {
        ProviderError::Detailed(ref detail) => match err.kind() {
            ProviderError::NotFound => SecretServiceError::NoSuchObject(detail.to_string()),
            ProviderError::Locked => SecretServiceError::IsLocked(detail.to_string()),
            ProviderError::InvalidInput(_) => SecretServiceError::InvalidArgs(detail.to_string()),
            _ => SecretServiceError::from(map_provider_error(err)),
        },
        ProviderError::NotFound => SecretServiceError::NoSuchObject("item not found".into()),
        ProviderError::InvalidInput(reason) => SecretServiceError::InvalidArgs(reason.to_string()),
        ProviderError::Locked => SecretServiceError::IsLocked("item is locked".to_string()),
        ProviderError::NotSupported => {
            SecretServiceError::NotSupported("not supported".to_string())
        }
        other => SecretServiceError::from(map_provider_error(other)),
    }
}

pub(crate) fn map_zbus_error(err: zbus::Error) -> FdoError {
    FdoError::Failed(format!("dbus error: {err}"))
}

/// Partition `(path, meta)` entries into `(unlocked, locked)` by glob matching.
///
/// Each attribute pattern is compiled before acquiring the cache lock.
/// The special key `"name"` matches against the item label.  All patterns must
/// match (AND semantics) for an item to be included.
fn partition_by_glob<'a>(
    entries: impl Iterator<Item = (&'a String, &'a ItemMeta)>,
    patterns: &[(&str, WildMatch)],
) -> (Vec<String>, Vec<String>) {
    let mut unlocked = Vec::new();
    let mut locked = Vec::new();

    'item: for (path, meta) in entries {
        for &(key, ref pattern) in patterns {
            if key == "name" {
                if !pattern.matches(meta.label.as_str()) {
                    continue 'item;
                }
                continue;
            }
            // Sidecar entries carry only HMAC fingerprints; match on key
            // presence and let the caller unlock and retry. Over-reports
            // rather than under-reports — matches the spec's `locked` array.
            if let Some(hashes) = &meta.attribute_hashes {
                if !hashes.contains_key(key) {
                    continue 'item;
                }
                continue;
            }
            let value = meta.attributes.get(key).map(String::as_str).unwrap_or("");
            if !pattern.matches(value) {
                continue 'item;
            }
        }
        if meta.locked {
            locked.push(path.clone());
        } else {
            unlocked.push(path.clone());
        }
    }

    (unlocked, locked)
}

fn make_item_path(parent: &str, provider: &str, item_id: &str) -> String {
    let provider_part = sanitize_component(provider);
    let item_part = sanitize_component(item_id);
    let hash = hash_id(&format!("{provider}:{item_id}"));
    format!("{parent}/{provider_part}_{item_part}_{hash:016x}")
}

fn sanitize_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

/// Compute a stable, deterministic u64 identifier for an item path component.
///
/// Uses SHA-256 (first 8 bytes as big-endian u64) instead of `DefaultHasher`,
/// which is explicitly non-deterministic across Rust versions and process restarts.
/// This ensures D-Bus object paths are stable across toolchain upgrades.
fn hash_id(input: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input.as_bytes());
    // SHA-256 always produces 32 bytes; slicing [..8] and converting to [u8; 8]
    // cannot fail.  Use unreachable! to make the invariant explicit without
    // disguising it as a handled error.
    u64::from_be_bytes(
        digest[..8]
            .try_into()
            .unwrap_or_else(|_| unreachable!("SHA-256 output is always 32 bytes")),
    )
}
#[cfg(test)]
impl ServiceState {
    /// Insert an entry directly into the item cache (test helper).
    ///
    /// Used to simulate items from providers that are currently locked
    /// (whose cache entries persisted from a prior unlock cycle).
    pub fn seed_item_cache(&self, path: &str, meta: ItemMeta) {
        self.cache
            .items
            .lock()
            .unwrap()
            .insert(path.to_string(), meta);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use rosec_core::router::RouterConfig;
    use rosec_core::{ProviderStatus, SecretBytes, UnlockInput};

    #[derive(Debug, Clone, Copy)]
    enum MockLoginSlot {
        Unsupported,
        Unavailable,
        Empty,
        Present,
    }

    #[derive(Debug, Default)]
    struct MockSync {
        status_fails: bool,
        file_local: bool,
        native: bool,
        login_slot: Option<MockLoginSlot>,
        auth_calls: AtomicUsize,
        last_primary: std::sync::Mutex<Option<Zeroizing<String>>>,
        auth_hangs: bool,
        legacy_suspension: bool,
        repair_test: bool,
        missing_snapshot: bool,
        slot_repaired: AtomicBool,
        grant_calls: AtomicUsize,
        local_calls: AtomicUsize,
        interactive_local_result: std::sync::Mutex<Option<Result<(), ProviderError>>>,
        sync_results: std::sync::Mutex<VecDeque<Result<(), ProviderError>>>,
        check_results: std::sync::Mutex<VecDeque<Result<bool, ProviderError>>>,
        sync_calls: AtomicUsize,
        check_calls: AtomicUsize,
        lock_calls: AtomicUsize,
        locked: AtomicBool,
        lock_fails: AtomicBool,
        block_status_once: AtomicBool,
        status_started: tokio::sync::Notify,
        status_resume: tokio::sync::Notify,
        block_sync: AtomicBool,
        block_list_once: AtomicBool,
        list_started: tokio::sync::Notify,
        list_resume: tokio::sync::Notify,
        sync_started: tokio::sync::Notify,
        sync_resume: tokio::sync::Notify,
    }

    #[derive(Debug)]
    struct MockEnrollment {
        id: &'static str,
        revoked: AtomicBool,
    }

    impl rosec_core::LogoutEnrollment for MockEnrollment {
        fn identity(&self) -> &str {
            self.id
        }
        fn revoke_local_unlock(&self) -> Result<(), ProviderError> {
            self.revoked.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    #[derive(Debug)]
    struct MockProvider {
        items: Vec<ItemMeta>,
        id: String,
        caps: &'static [Capability],
        sync: Option<Arc<MockSync>>,
        enrollment: Option<Arc<MockEnrollment>>,
    }

    impl MockProvider {
        fn new(items: Vec<ItemMeta>) -> Self {
            Self {
                items,
                id: "mock".to_string(),
                caps: &[],
                sync: None,
                enrollment: None,
            }
        }

        /// A mock with a specific id and capability set, for provider
        /// selection tests.
        fn configured(id: &str, caps: &'static [Capability]) -> Self {
            Self {
                items: Vec::new(),
                id: id.to_string(),
                caps,
                sync: None,
                enrollment: None,
            }
        }

        fn syncable(id: &str) -> (Arc<Self>, Arc<MockSync>) {
            let sync = Arc::new(MockSync::default());
            let provider = Arc::new(Self {
                items: vec![],
                id: id.to_string(),
                caps: &[Capability::Sync],
                sync: Some(Arc::clone(&sync)),
                enrollment: None,
            });
            (provider, sync)
        }
    }

    #[async_trait::async_trait]
    impl Provider for MockProvider {
        fn id(&self) -> &str {
            &self.id
        }

        fn logout_enrollment(&self) -> Option<Arc<dyn rosec_core::LogoutEnrollment>> {
            self.enrollment
                .as_ref()
                .map(|e| Arc::clone(e) as Arc<dyn rosec_core::LogoutEnrollment>)
        }

        async fn lock_after_remote_logout(&self) -> Result<(), ProviderError> {
            if let Some(owner) = self.logout_enrollment() {
                owner.revoke_local_unlock()?;
            }
            self.lock().await
        }

        // A visible fixture field lets tests drive the real targeted prompt over a socket pair.
        fn unlock_timeout(&self) -> std::time::Duration {
            if self.sync.as_ref().is_some_and(|s| s.auth_hangs) {
                std::time::Duration::from_millis(50)
            } else {
                std::time::Duration::from_secs(30)
            }
        }

        fn has_login_password_snapshot(&self) -> bool {
            !self.sync.as_ref().is_some_and(|s| s.missing_snapshot)
        }

        fn login_password_slot_active(&self) -> Result<bool, ProviderError> {
            if let Some(sync) = &self.sync
                && sync.repair_test
            {
                return Ok(sync.slot_repaired.load(Ordering::SeqCst));
            }
            Ok(self.login_password_slot()?.is_some())
        }

        async fn enroll_login_password(
            &self,
            grant: u128,
            password: Zeroizing<String>,
            label: String,
        ) -> Result<String, ProviderError> {
            let sync = self.sync.as_ref().unwrap();
            assert!(sync.repair_test);
            assert_eq!(grant, 1);
            assert_eq!(password.as_str(), "fixture-linux");
            assert_eq!(label, "PAM");
            sync.slot_repaired.store(true, Ordering::SeqCst);
            Ok("restored".into())
        }

        fn login_password_recovery(
            &self,
        ) -> Result<rosec_core::LoginPasswordRecovery, ProviderError> {
            if self.sync.as_ref().is_some_and(|s| s.legacy_suspension) {
                return Ok(rosec_core::LoginPasswordRecovery::UnknownSuspended);
            }
            Ok(match self.login_password_slot()? {
                Some((_, label)) => rosec_core::LoginPasswordRecovery::Enrolled(label),
                None => rosec_core::LoginPasswordRecovery::None,
            })
        }

        fn password_field(&self) -> rosec_core::AuthField {
            rosec_core::AuthField {
                id: "password",
                label: "Fixture input",
                placeholder: "",
                required: true,
                kind: rosec_core::AuthFieldKind::Text,
            }
        }

        fn capabilities(&self) -> &'static [Capability] {
            self.caps
        }

        fn name(&self) -> &str {
            "Mock"
        }

        fn kind(&self) -> &str {
            if self.sync.as_ref().is_some_and(|s| s.native) {
                "local"
            } else {
                "mock"
            }
        }

        fn primary_unlock_is_local(&self) -> bool {
            self.sync.as_ref().is_some_and(|s| s.file_local)
        }

        async fn status(&self) -> Result<ProviderStatus, ProviderError> {
            if let Some(sync) = &self.sync
                && sync.block_status_once.swap(false, Ordering::SeqCst)
            {
                sync.status_started.notify_one();
                sync.status_resume.notified().await;
            }
            if self.sync.as_ref().is_some_and(|s| s.status_fails) {
                return Err(ProviderError::Unavailable("private status payload".into()));
            }
            Ok(ProviderStatus {
                locked: self
                    .sync
                    .as_ref()
                    .is_some_and(|s| s.locked.load(Ordering::SeqCst)),
                last_sync: None,
                cached: false,
                offline_cache: false,
                last_cache_write: None,
            })
        }

        async fn change_login_password(
            &self,
            old: zeroize::Zeroizing<String>,
            new: zeroize::Zeroizing<String>,
        ) -> Result<(), ProviderError> {
            assert_eq!(old.as_str(), "old-linux");
            assert_eq!(new.as_str(), "new-linux");
            Ok(())
        }

        fn login_password_slot(&self) -> Result<Option<(String, String)>, ProviderError> {
            let enrolled = match self.sync.as_ref().and_then(|s| s.login_slot) {
                Some(MockLoginSlot::Unsupported) => return Err(ProviderError::NotSupported),
                Some(MockLoginSlot::Unavailable) => return Err(ProviderError::Locked),
                Some(MockLoginSlot::Empty) => false,
                Some(MockLoginSlot::Present) => true,
                None => {
                    self.caps.contains(&Capability::LoginPassword)
                        && !self.sync.as_ref().is_some_and(|s| s.legacy_suspension)
                }
            };
            Ok(enrolled.then(|| ("id".into(), "PAM".into())))
        }

        async fn unlock_with_login_password(
            &self,
            password: zeroize::Zeroizing<String>,
        ) -> Result<(), ProviderError> {
            assert_eq!(password.as_str(), "entered");
            let sync = self.sync.as_ref().unwrap();
            sync.local_calls.fetch_add(1, Ordering::SeqCst);
            let result = sync
                .interactive_local_result
                .lock()
                .unwrap()
                .take()
                .unwrap();
            if result.is_ok() {
                sync.locked.store(false, Ordering::SeqCst);
            }
            result
        }

        async fn unlock(&self, input: UnlockInput) -> Result<(), ProviderError> {
            if let Some(sync) = &self.sync {
                if let UnlockInput::Password(password) = input {
                    *sync.last_primary.lock().unwrap() = Some(password);
                }
                if sync.auth_hangs {
                    std::future::pending::<()>().await;
                }
                sync.auth_calls.fetch_add(1, Ordering::SeqCst);
                sync.locked.store(false, Ordering::SeqCst);
            }
            Ok(())
        }

        async fn authenticate_login_password_slot(
            &self,
            input: UnlockInput,
            _action: LoginPasswordSlotAction,
        ) -> Result<u128, ProviderError> {
            if let Some(sync) = &self.sync {
                sync.grant_calls.fetch_add(1, Ordering::SeqCst);
            }
            self.unlock(input).await?;
            Ok(1)
        }

        async fn lock(&self) -> Result<(), ProviderError> {
            if let Some(sync) = &self.sync {
                sync.lock_calls.fetch_add(1, Ordering::SeqCst);
                if sync.lock_fails.load(Ordering::SeqCst) {
                    return Err(ProviderError::Unavailable("lock fixture".into()));
                }
                sync.locked.store(true, Ordering::SeqCst);
            }
            Ok(())
        }

        async fn sync(&self) -> Result<(), ProviderError> {
            let sync = self.sync.as_ref().ok_or(ProviderError::NotSupported)?;
            sync.sync_calls.fetch_add(1, Ordering::SeqCst);
            if sync.block_sync.load(Ordering::SeqCst) {
                sync.sync_started.notify_one();
                sync.sync_resume.notified().await;
            }
            sync.sync_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(()))
        }

        async fn check_remote_changed(&self) -> Result<bool, ProviderError> {
            let Some(sync) = &self.sync else {
                return Ok(true);
            };
            sync.check_calls.fetch_add(1, Ordering::SeqCst);
            sync.check_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(true))
        }

        async fn list_items(&self) -> Result<Vec<ItemMeta>, ProviderError> {
            if let Some(sync) = &self.sync
                && sync.block_list_once.swap(false, Ordering::SeqCst)
            {
                sync.list_started.notify_one();
                sync.list_resume.notified().await;
            }
            Ok(self.items.clone())
        }

        async fn search(&self, attrs: &Attributes) -> Result<Vec<ItemMeta>, ProviderError> {
            let results = self
                .items
                .iter()
                .filter(|item| attrs.iter().all(|(k, v)| item.attributes.get(k) == Some(v)))
                .cloned()
                .collect();
            Ok(results)
        }

        /// Return a simple set of item attributes for testing the attribute model.
        ///
        /// Items with id "rich-item" expose `password` and `totp` as secret attrs.
        /// All others return `NotSupported` so the fallback to `primary_secret` is tested.
        async fn get_item_attributes(
            &self,
            id: &str,
        ) -> Result<rosec_core::ItemAttributes, ProviderError> {
            if id == "rich-item" {
                Ok(rosec_core::ItemAttributes {
                    public: Attributes::new(),
                    secret_names: vec!["password".to_string(), "totp".to_string()],
                })
            } else {
                // Return empty attributes so primary_secret can try the default attr
                Ok(rosec_core::ItemAttributes {
                    public: Attributes::new(),
                    secret_names: vec!["secret".to_string()],
                })
            }
        }

        async fn get_secret_attr(
            &self,
            id: &str,
            attr: &str,
        ) -> Result<SecretBytes, ProviderError> {
            if id == "rich-item" && attr == "password" {
                Ok(SecretBytes::new(b"rich-password".to_vec()))
            } else if id == "rich-item" && attr == "totp" {
                Ok(SecretBytes::new(b"JBSWY3DPEHPK3PXP".to_vec()))
            } else if attr == "secret" {
                Ok(SecretBytes::new(format!("secret-{id}").into_bytes()))
            } else {
                Err(ProviderError::NotFound)
            }
        }
    }

    async fn new_state(items: Vec<ItemMeta>) -> Arc<ServiceState> {
        let provider = Arc::new(MockProvider::new(items));
        let router = Arc::new(Router::new(RouterConfig {
            dedup_strategy: rosec_core::DedupStrategy::Newest,
            dedup_time_fallback: rosec_core::DedupTimeFallback::Created,
        }));
        let sessions = Arc::new(SessionManager::new());
        let conn = match Connection::session().await {
            Ok(conn) => conn,
            Err(err) => panic!("session bus failed: {err}"),
        };
        Arc::new(ServiceState::new(
            vec![provider],
            router,
            sessions,
            conn,
            tokio::runtime::Handle::current(),
        ))
    }

    async fn state_with(providers: Vec<Arc<dyn Provider>>) -> Arc<ServiceState> {
        let router = Arc::new(Router::new(RouterConfig {
            dedup_strategy: rosec_core::DedupStrategy::Newest,
            dedup_time_fallback: rosec_core::DedupTimeFallback::Created,
        }));
        let sessions = Arc::new(SessionManager::new());
        let conn = Connection::session()
            .await
            .unwrap_or_else(|e| panic!("session bus failed: {e}"));
        Arc::new(ServiceState::new(
            providers,
            router,
            sessions,
            conn,
            tokio::runtime::Handle::current(),
        ))
    }

    fn answering_provider_prompts() -> (std::os::unix::net::UnixStream, std::thread::JoinHandle<()>)
    {
        use std::io::{Read, Write};
        let (tty, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let responder = std::thread::spawn(move || {
            let mut line = Vec::new();
            let mut byte = [0; 1];
            while peer.read(&mut byte).is_ok_and(|n| n == 1) {
                line.push(byte[0]);
                if line.ends_with(b"Fixture input: ") {
                    peer.write_all(b"provider-only\n").unwrap();
                    line.clear();
                }
            }
        });
        (tty, responder)
    }

    fn unlock_terminal(
        provider_answer: &'static [u8],
        answer: &'static str,
    ) -> (std::fs::File, std::thread::JoinHandle<Vec<u8>>) {
        use std::io::{Read, Write};
        use std::os::fd::FromRawFd;
        let (master, slave) = crate::tty::tests::openpty_pair();
        // SAFETY: openpty_pair transfers ownership of both descriptors.
        let mut terminal = unsafe { std::fs::File::from_raw_fd(master) };
        let slave = unsafe { std::fs::File::from_raw_fd(slave) };
        let thread = std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut b = [0];
            while terminal.read(&mut b).is_ok_and(|n| n == 1) {
                seen.push(b[0]);
                if seen.ends_with(b"Fixture input: ") {
                    terminal.write_all(provider_answer).unwrap();
                }
                if seen.ends_with(b"Linux login password: ") || seen.ends_with(b"[y/N]: ") {
                    // A prompt must be ready for input immediately, even for a fast paste.
                    writeln!(terminal, "{answer}").unwrap();
                }
            }
            seen
        });
        (slave, thread)
    }

    #[tokio::test]
    async fn unlock_prompts_for_active_local_slots_and_usable_snapshots() {
        use crate::unlock::{CredentialSink, unlock_interactive};
        use std::os::fd::AsRawFd;
        for (mixed, live) in [(false, false), (true, false), (true, true)] {
            let mut providers: Vec<Arc<dyn Provider>> = Vec::new();
            for id in ["paused", "missing", "active"] {
                if !mixed && id == "active" {
                    continue;
                }
                let control = Arc::new(MockSync {
                    repair_test: id == "paused",
                    file_local: live && id == "active",
                    missing_snapshot: live || id == "missing",
                    ..Default::default()
                });
                control.locked.store(true, Ordering::SeqCst);
                if id == "active" {
                    *control.interactive_local_result.lock().unwrap() = Some(Ok(()));
                }
                providers.push(Arc::new(MockProvider {
                    sync: Some(control),
                    ..MockProvider::configured(id, &[Capability::LoginPassword])
                }));
            }
            let state = state_with(providers).await;
            let (tty, thread) = unlock_terminal(b"\n", "entered");
            let sink = CredentialSink::tty(tty.as_raw_fd(), None);
            let results = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                unlock_interactive(state, &sink, false),
            )
            .await
            .unwrap()
            .unwrap();
            drop(tty);
            let output = String::from_utf8(thread.join().unwrap()).unwrap();
            let opening = output.split("Sign in to").next().unwrap();
            assert!(
                !opening.contains("paused") && !opening.contains("missing"),
                "{output}"
            );
            assert_eq!(opening.contains("active"), mixed);
            if live {
                let success = results.iter().find(|r| r.success).unwrap();
                assert_eq!(success.message, "unlocked with enrolled login password");
            }
            assert_eq!(
                output.matches("Linux login password").count(),
                usize::from(mixed)
            );
            assert!(!output.contains("No eligible"));
            assert_eq!(results.iter().filter(|r| r.message == "skipped").count(), 2);
            assert_eq!(
                results.iter().filter(|r| r.success).count(),
                usize::from(mixed)
            );
        }
    }

    #[tokio::test]
    async fn suspended_unlock_restores_only_after_consent_and_pam_verification() {
        use crate::unlock::{CredentialSink, guided_sign_in};
        use std::os::fd::AsRawFd;
        for (reuse, answer, pam_ok) in [
            (false, "", true),
            (false, "fixture-linux", false),
            (false, "fixture-linux", true),
            (true, "", true),
            (true, "n", true),
            (true, "maybe", true),
            (true, "y", false),
            (true, "Y", true),
            (true, "yes", true),
        ] {
            let control = Arc::new(MockSync {
                repair_test: true,
                ..Default::default()
            });
            control.locked.store(true, Ordering::SeqCst);
            let provider: Arc<dyn Provider> = Arc::new(MockProvider {
                sync: Some(Arc::clone(&control)),
                ..MockProvider::configured("work", &[Capability::LoginPassword])
            });
            let state = state_with(vec![Arc::clone(&provider)]).await;
            let (slave, thread) = unlock_terminal(b"provider-only\n", answer);
            let sink = CredentialSink::tty(slave.as_raw_fd(), None);
            let mut login = reuse.then(|| "fixture-linux".to_string().into());
            let verified = AtomicBool::new(false);
            let message = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                guided_sign_in(
                    &state,
                    &sink,
                    &provider,
                    "Login-password unlock is paused.",
                    &mut login,
                    async |password: &str| {
                        assert_eq!(password, "fixture-linux");
                        verified.store(true, Ordering::SeqCst);
                        anyhow::ensure!(pam_ok, "PAM rejected this login password");
                        Ok(())
                    },
                ),
            )
            .await
            .unwrap()
            .unwrap();
            drop(slave);
            let output = String::from_utf8(thread.join().unwrap()).unwrap();
            assert!(output.contains("Enter to skip"), "{output}");
            assert_eq!(output.contains("[y/N]"), reuse);
            assert_eq!(output.contains("Linux login password: "), !reuse);
            assert!(!output.contains("Press Enter with"));
            assert!(!output.contains("Vault unlocked."));
            assert_eq!(output.matches("Sign in to").count(), 1);
            assert!(!output.contains("fixture-linux"));
            let consent = matches!(answer, "fixture-linux" | "y" | "Y" | "yes");
            assert_eq!(verified.load(Ordering::SeqCst), consent);
            assert_eq!(login.is_some(), pam_ok && (reuse || consent));
            assert_eq!(
                control.slot_repaired.load(Ordering::SeqCst),
                consent && pam_ok
            );
            assert_eq!(control.grant_calls.load(Ordering::SeqCst), 1);
            assert_eq!(control.auth_calls.load(Ordering::SeqCst), 1);
            assert!(!control.locked.load(Ordering::SeqCst));
            assert!(
                message.contains(if !pam_ok {
                    "PAM rejected"
                } else if !consent {
                    "paused"
                } else {
                    "Linux login unlock restored"
                }),
                "{message}"
            );
        }
    }

    #[tokio::test]
    async fn guided_unlock_times_out_legacy_recovery_auth_and_continues() {
        use crate::unlock::{CredentialSink, unlock_interactive};
        use std::os::fd::AsRawFd;
        let hanging = Arc::new(MockSync {
            auth_hangs: true,
            legacy_suspension: true,
            ..Default::default()
        });
        hanging.locked.store(true, Ordering::SeqCst);
        let (healthy, healthy_state) = MockProvider::syncable("next");
        healthy_state.locked.store(true, Ordering::SeqCst);
        let providers: Vec<Arc<dyn Provider>> = vec![
            Arc::new(MockProvider {
                sync: Some(Arc::clone(&hanging)),
                ..MockProvider::configured("legacy", &[Capability::LoginPassword])
            }),
            healthy,
        ];
        let state = state_with(providers).await;
        let (tty, responder) = answering_provider_prompts();
        let sink = CredentialSink::tty(tty.as_raw_fd(), None);
        let results = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            unlock_interactive(state, &sink, false),
        )
        .await
        .unwrap()
        .unwrap();
        drop(tty);
        responder.join().unwrap();
        let legacy = results.iter().find(|r| r.provider_id == "legacy").unwrap();
        assert!(
            !legacy.success && legacy.message.contains("timed out"),
            "{legacy:?}"
        );
        assert_eq!(hanging.grant_calls.load(Ordering::SeqCst), 1);
        assert_eq!(hanging.local_calls.load(Ordering::SeqCst), 0);
        assert!(results.iter().any(|r| r.provider_id == "next" && r.success));
    }

    #[tokio::test]
    async fn interactive_unlock_routes_each_provider_independently() {
        use crate::unlock::{CredentialSink, unlock_entered_password};
        use std::os::fd::AsRawFd;

        for local_only in [false, true] {
            let mut counters = Vec::new();
            let mut providers: Vec<Arc<dyn Provider>> = Vec::new();
            for (id, local) in [
                ("cached", Some(Ok(()))),
                ("different-password", Some(Err(ProviderError::AuthFailed))),
                ("suspended", Some(Err(ProviderError::Locked))),
                ("online", None),
                (
                    "expired",
                    Some(Err(ProviderError::OfflineCacheExpired {
                        age_days: 11,
                        max_days: 10,
                    })),
                ),
                ("missing", Some(Err(ProviderError::NotFound))),
                (
                    "damaged",
                    Some(Err(ProviderError::Unavailable("invalid snapshot".into()))),
                ),
            ] {
                let sync = Arc::new(MockSync::default());
                sync.locked.store(true, Ordering::SeqCst);
                let caps: &'static [Capability] = if local.is_some() {
                    &[Capability::LoginPassword, Capability::Sync]
                } else {
                    &[Capability::Sync]
                };
                *sync.interactive_local_result.lock().unwrap() = local;
                providers.push(Arc::new(MockProvider {
                    sync: Some(Arc::clone(&sync)),
                    ..MockProvider::configured(id, caps)
                }));
                counters.push(sync);
            }
            for (id, native) in [("private-vault", true), ("password-file", false)] {
                let sync = Arc::new(MockSync {
                    native,
                    file_local: !native,
                    ..Default::default()
                });
                sync.locked.store(true, Ordering::SeqCst);
                *sync.interactive_local_result.lock().unwrap() = Some(Ok(()));
                let caps: &'static [Capability] = if native {
                    &[Capability::KeyWrapping]
                } else {
                    &[]
                };
                providers.push(Arc::new(MockProvider {
                    sync: Some(Arc::clone(&sync)),
                    ..MockProvider::configured(id, caps)
                }));
                counters.push(sync);
            }
            let state = state_with(providers.clone()).await;
            let (tty, prompt_responder) = answering_provider_prompts();
            let sink = CredentialSink::tty(tty.as_raw_fd(), None);
            let results = unlock_entered_password(
                &state,
                &sink,
                providers
                    .into_iter()
                    .map(crate::unlock::UnlockTarget::new)
                    .collect(),
                Some("entered".to_owned().into()),
                local_only,
            )
            .await
            .unwrap();
            drop(tty);
            prompt_responder.join().unwrap();
            assert_eq!(
                results.iter().map(|r| r.success).collect::<Vec<_>>(),
                [
                    true,
                    !local_only,
                    false,
                    !local_only,
                    !local_only,
                    !local_only,
                    false,
                    true,
                    true
                ]
            );
            assert!(results[0].message.contains("snapshot"));
            assert!(results[7].message.contains("local vault key"));
            assert!(results[8].message.contains("local provider password"));
            for (index, sync) in counters.iter().enumerate() {
                let online = !local_only && matches!(index, 1 | 3 | 4 | 5);
                if online {
                    assert_eq!(
                        sync.last_primary
                            .lock()
                            .unwrap()
                            .as_ref()
                            .map(|v| v.as_str()),
                        Some("provider-only")
                    );
                }
                assert_eq!(
                    sync.auth_calls.load(Ordering::SeqCst),
                    usize::from(online || sync.file_local)
                );
                assert_eq!(sync.sync_calls.load(Ordering::SeqCst), usize::from(online));
                assert_eq!(
                    sync.local_calls.load(Ordering::SeqCst),
                    usize::from(index != 3 && !sync.file_local)
                );
            }
        }
    }

    #[tokio::test]
    async fn cached_rotation_requires_the_verified_replacement() {
        let provider: Arc<dyn Provider> = Arc::new(MockProvider::configured(
            "cached",
            &[Capability::LoginPassword],
        ));
        let state = state_with(vec![Arc::clone(&provider)]).await;
        async fn verify(password: &str) -> anyhow::Result<()> {
            anyhow::ensure!(password == "new-linux", "PAM rejected replacement");
            Ok(())
        }
        for (replacement, accepted) in [("unrelated", false), ("new-linux", true)] {
            let result = state
                .rotate_cached_login_password(
                    &provider,
                    "old-linux".to_owned().into(),
                    replacement.to_owned().into(),
                    verify,
                )
                .await;
            assert_eq!(result.is_ok(), accepted);
        }
    }

    #[tokio::test]
    async fn queued_logout_survives_reload_without_locking_another_enrollment() {
        for same in [true, false] {
            let owner = Arc::new(MockEnrollment {
                id: "first",
                revoked: AtomicBool::new(false),
            });
            let original: Arc<dyn Provider> = Arc::new(MockProvider {
                enrollment: Some(Arc::clone(&owner)),
                ..MockProvider::configured("work", &[])
            });
            let source = RemoteLogoutSource::new(&original);
            let state = state_with(vec![Arc::clone(&original)]).await;
            assert!(state.hotreload_remove_provider("work").await);
            drop(original);
            assert!(source.instance.upgrade().is_none());
            let current = if same {
                Arc::clone(&owner)
            } else {
                Arc::new(MockEnrollment {
                    id: "new",
                    revoked: AtomicBool::new(false),
                })
            };
            let locks = Arc::new(MockSync::default());
            let replacement: Arc<dyn Provider> = Arc::new(MockProvider {
                enrollment: Some(Arc::clone(&current)),
                sync: Some(Arc::clone(&locks)),
                ..MockProvider::configured("work", &[])
            });
            state.hotreload_add_provider(replacement);
            state.auto_lock_after_remote_logout(&source).await.unwrap();
            assert!(owner.revoked.load(Ordering::SeqCst));
            assert_eq!(current.revoked.load(Ordering::SeqCst), same);
            assert_eq!(locks.lock_calls.load(Ordering::SeqCst), usize::from(same));
        }
    }

    #[tokio::test]
    async fn remote_logout_attempts_every_lock_after_errors() {
        let (source, first) = MockProvider::syncable("source");
        let (broken, second) = MockProvider::syncable("broken");
        let (vault, last) = MockProvider::syncable("vault");
        first.lock_fails.store(true, Ordering::SeqCst);
        second.lock_fails.store(true, Ordering::SeqCst);
        let source: Arc<dyn Provider> = source;
        let state = state_with(vec![broken, vault, Arc::clone(&source)]).await;
        let error = state
            .auto_lock_after_remote_logout(&RemoteLogoutSource::new(&source))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("source") && error.contains("broken"));
        assert!(last.locked.load(Ordering::SeqCst));
        for control in [&first, &second, &last] {
            assert_eq!(control.lock_calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn login_slot_authentication_rejects_a_replaced_provider_instance() {
        let (original, _) = MockProvider::syncable("mock");
        let original: Arc<dyn Provider> = original;
        let state = state_with(vec![Arc::clone(&original)]).await;
        assert!(state.hotreload_remove_provider("mock").await);
        let (replacement, _) = MockProvider::syncable("mock");
        replacement.lock().await.unwrap();
        let replacement: Arc<dyn Provider> = replacement;
        state.hotreload_add_provider(Arc::clone(&replacement));

        let fields = HashMap::from([(
            original.password_field().id.to_owned(),
            Zeroizing::new("fixture password".to_owned()),
        )]);
        let result = state
            .try_auth_provider_instance(&original, fields, Some(LoginPasswordSlotAction::Enroll))
            .await;

        assert!(matches!(result, Err(ProviderError::Locked)));
        assert!(original.status().await.unwrap().locked);
        assert!(replacement.status().await.unwrap().locked);
    }

    #[tokio::test]
    async fn login_slot_authentication_populates_search_before_enrollment() {
        let provider: Arc<dyn Provider> = Arc::new(MockProvider {
            caps: &[Capability::LoginPassword],
            ..MockProvider::new(vec![meta("new-item", "New item", false)])
        });
        let state = state_with(vec![Arc::clone(&provider)]).await;
        let query = HashMap::new();
        assert!(state.search_items_partition(&query).unwrap().0.is_empty());

        let fields = HashMap::from([(
            provider.password_field().id.to_owned(),
            Zeroizing::new("fixture password".to_owned()),
        )]);
        let _full_refresh = state.events.refresh_guard().await;
        let authorization = tokio::time::timeout(
            Duration::from_secs(1),
            state.try_auth_provider_instance(
                &provider,
                fields,
                Some(LoginPasswordSlotAction::Enroll),
            ),
        )
        .await
        .expect("enrollment refresh must not wait for the global refresh guard")
        .unwrap();

        assert!(authorization.is_some());
        let (unlocked, locked) = state.search_items_partition(&query).unwrap();
        assert_eq!(unlocked.len(), 1);
        assert!(locked.is_empty());
    }

    #[tokio::test]
    async fn inventory_fetches_overlap_with_a_bound_and_preserve_registry_order() {
        let mut providers: Vec<Arc<dyn Provider>> = Vec::new();
        let mut controls = Vec::new();
        for i in 0..=PROVIDER_REFRESH_CONCURRENCY {
            let (provider, control) = MockProvider::syncable(&format!("provider-{i}"));
            control.block_list_once.store(true, Ordering::SeqCst);
            controls.push(control);
            providers.push(provider);
        }
        let state = state_with(providers).await;
        let (batch, rest) = controls.split_at(PROVIDER_REFRESH_CONCURRENCY);
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(state.fetch_entries(state.providers_ordered()), async {
                for control in batch {
                    control.list_started.notified().await;
                }
                assert!(rest[0].block_list_once.load(Ordering::SeqCst));
                // A later completion must admit the next provider even when
                // the first provider has not returned yet.
                batch[1].list_resume.notify_one();
                rest[0].list_started.notified().await;
                for control in batch {
                    control.list_resume.notify_one();
                }
                rest[0].list_resume.notify_one();
            })
        })
        .await
        .expect("bounded fetch stalled");
        let ids: Vec<_> = result.unwrap().into_iter().map(|(id, _)| id).collect();
        assert_eq!(ids, state.registry.order_snapshot());
    }

    #[tokio::test]
    async fn scheduled_check_can_sync_while_another_status_is_pending() {
        let (a, ready) = MockProvider::syncable("ready");
        let (b, busy) = MockProvider::syncable("busy");
        let state = state_with(vec![a, b]).await;
        ready.block_sync.store(true, Ordering::SeqCst);
        busy.block_status_once.store(true, Ordering::SeqCst);
        let mut last_checked = HashMap::new();
        let (checks, released) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(state.check_due_providers(&last_checked, 5), async {
                busy.status_started.notified().await;
                ready.sync_started.notified().await;
                let released = Instant::now();
                ready.sync_resume.notify_one();
                busy.status_resume.notify_one();
                released
            })
        })
        .await
        .expect("busy status blocked the other provider");
        for check in checks {
            let ScheduledCheck::Attempted {
                provider_id,
                started,
                result,
                ..
            } = check
            else {
                panic!("both providers are unlocked");
            };
            assert!(result.unwrap());
            last_checked.insert(provider_id, started);
        }
        assert!(last_checked["ready"] <= released);
        assert!(last_checked["busy"] >= released);
        assert!(state.check_due_providers(&last_checked, 5).await.is_empty());
        busy.locked.store(true, Ordering::SeqCst);
        assert!(
            matches!(state.check_due_providers(&last_checked, 5).await.as_slice(),
            [ScheduledCheck::Locked(id)] if id == "busy")
        );
    }

    #[tokio::test]
    async fn refresh_sync_overlap_keeps_locked_and_failing_providers_isolated() {
        let (a, first) = MockProvider::syncable("first");
        let (b, second) = MockProvider::syncable("second");
        let (c, locked) = MockProvider::syncable("locked");
        first.block_sync.store(true, Ordering::SeqCst);
        second.block_sync.store(true, Ordering::SeqCst);
        locked.locked.store(true, Ordering::SeqCst);
        first
            .sync_results
            .lock()
            .unwrap()
            .push_back(Err(ProviderError::Unavailable("offline".into())));
        let local = Arc::new(MockSync::default());
        let d = Arc::new(MockProvider {
            sync: Some(Arc::clone(&local)),
            ..MockProvider::configured("local", &[])
        });
        let state = state_with(vec![a, b, c, d]).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(state.sync_unlocked_providers(), async {
                first.sync_started.notified().await;
                second.sync_started.notified().await;
                first.sync_resume.notify_one();
                second.sync_resume.notify_one();
            });
        })
        .await
        .expect("independent syncs stalled");
        assert_eq!(local.sync_calls.load(Ordering::SeqCst), 0);
        assert_eq!(locked.sync_calls.load(Ordering::SeqCst), 0);
        assert_eq!(second.sync_calls.load(Ordering::SeqCst), 1);
        assert!(!state.try_sync_provider("first").await.unwrap());
        assert_eq!(first.sync_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn full_refresh_retries_after_provider_refresh_commits() {
        let control = Arc::new(MockSync::default());
        control.block_list_once.store(true, Ordering::SeqCst);
        let provider: Arc<dyn Provider> = Arc::new(MockProvider {
            sync: Some(Arc::clone(&control)),
            ..MockProvider::new(vec![meta("item", "New item", false)])
        });
        let unrelated: Arc<dyn Provider> = Arc::new(MockProvider::configured("other", &[]));
        let state = state_with(vec![provider, Arc::clone(&unrelated)]).await;
        let (full, ()) = tokio::join!(state.refresh_cache_inner(), async {
            control.list_started.notified().await;
            state.refresh_provider_inventory(&unrelated).await.unwrap();
            control.list_resume.notify_one();
        });
        assert_eq!(full.unwrap(), 1);
    }

    #[tokio::test]
    async fn pam_pipe_enforces_live_enrollment_policy() {
        use MockLoginSlot::*;
        use rosec_core::config::ProviderClass::*;
        use std::io::Write as _;

        let mut providers: Vec<Arc<dyn Provider>> = Vec::new();
        let mut controls = HashMap::new();
        let login = &[Capability::LoginPassword][..];
        for (id, class, caps, slot) in [
            ("keyring", Local, &[][..], Unsupported),
            (
                "native",
                NativeVault,
                &[Capability::KeyWrapping][..],
                Unsupported,
            ),
            ("remote", Remote, &[][..], Unsupported),
            ("unenrolled", Local, login, Empty),
            ("enrolled", Remote, login, Present),
            ("disabled", Local, &[][..], Present),
            ("degraded-local", Local, &[][..], Unavailable),
            ("degraded-remote", Remote, &[][..], Unavailable),
            ("unreadable", Local, login, Unavailable),
            ("uncertain", Remote, login, Empty),
        ] {
            let sync = Arc::new(MockSync {
                native: class == NativeVault,
                file_local: class == Local,
                login_slot: Some(slot),
                legacy_suspension: id == "uncertain",
                ..Default::default()
            });
            controls.insert(id, Arc::clone(&sync));
            providers.push(Arc::new(MockProvider {
                sync: Some(sync),
                ..MockProvider::configured(id, caps)
            }));
        }
        let state = state_with(providers).await;
        let server = state.conn();
        let path = "/org/rosec/Daemon";
        server
            .object_server()
            .at(
                path,
                crate::daemon::RosecManagement::new(Arc::clone(&state)),
            )
            .await
            .unwrap();
        let client = Connection::session().await.unwrap();
        let proxy = zbus::Proxy::new(
            &client,
            server.unique_name().unwrap(),
            path,
            "org.rosec.Daemon",
        )
        .await
        .unwrap();

        let classes: HashMap<String, Vec<String>> =
            proxy.call("ProviderClasses", &()).await.unwrap();
        assert_eq!(classes["native"], ["native-vault"]);
        assert_eq!(classes["keyring"], ["local"]);
        assert_eq!(classes["remote"], ["remote"]);
        assert_eq!(classes["enrolled"], ["enrolled", "remote"]);
        assert_eq!(classes["degraded-local"], ["local"]);
        assert_eq!(classes["degraded-remote"], ["remote"]);

        for (policy, eligible) in [
            (&[NativeVault, Enrolled][..], &["native", "enrolled"][..]),
            (&[Enrolled], &["enrolled"]),
            (&[], &[]),
            (&[Local], &["keyring", "unenrolled"]),
            (&[Remote], &["remote", "enrolled"]),
            (
                &[Local, NativeVault, Remote, Enrolled],
                &["enrolled", "keyring", "native", "remote", "unenrolled"],
            ),
        ] {
            let mut config = state.live_config();
            config.service.pam_allowed_providers = policy.to_vec();
            state.update_live_config(config);
            for method in ["UnlockPamFromPipe", "UnlockLocalFromPipe"] {
                for (&id, control) in &controls {
                    let provider = state.provider_by_id(id).unwrap();
                    control.locked.store(true, Ordering::SeqCst);
                    *control.interactive_local_result.lock().unwrap() = Some(Ok(()));
                    let (read, mut write) = std::io::pipe().unwrap();
                    write.write_all(b"entered").unwrap();
                    drop(write);
                    let fd = zbus::OwnedFd::from(std::os::fd::OwnedFd::from(read));
                    let unlocked: bool = proxy.call(method, &(id, fd)).await.unwrap();
                    let expected =
                        eligible.contains(&id) && (id != "remote" || method == "UnlockPamFromPipe");
                    assert_eq!(unlocked, expected, "{id}, {policy:?}, {method}");
                    assert_eq!(!provider.status().await.unwrap().locked, expected);
                }
            }
        }

        // A disabled or unreadable slot must prevent both unlock routes.
        for id in [
            "degraded-local",
            "degraded-remote",
            "unreadable",
            "uncertain",
            "disabled",
        ] {
            assert_eq!(controls[id].auth_calls.load(Ordering::SeqCst), 0);
            assert_eq!(controls[id].local_calls.load(Ordering::SeqCst), 0);
        }

        // Even the broadest policy keeps failed enrollments on the enrolled path.
        let control = &controls["enrolled"];
        control.locked.store(true, Ordering::SeqCst);
        *control.interactive_local_result.lock().unwrap() = Some(Err(ProviderError::AuthFailed));
        let (read, mut write) = std::io::pipe().unwrap();
        write.write_all(b"entered").unwrap();
        drop(write);
        let fd = zbus::OwnedFd::from(std::os::fd::OwnedFd::from(read));
        assert!(
            proxy
                .call::<_, _, bool>("UnlockPamFromPipe", &("enrolled", fd))
                .await
                .is_err()
        );
        assert_eq!(control.auth_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pam_restore_publishes_only_the_unlocked_provider_without_waiting_for_global_refresh() {
        let provider: Arc<dyn Provider> = Arc::new(MockProvider {
            caps: &[Capability::LoginPassword],
            ..MockProvider::new(vec![meta("pam-item", "PAM item", false)])
        });
        let unrelated: Arc<dyn Provider> = Arc::new(MockProvider {
            id: "unrelated".into(),
            ..MockProvider::new(vec![meta("unrelated-item", "Unrelated item", false)])
        });
        let state = state_with(vec![unrelated, Arc::clone(&provider)]).await;
        let _full_refresh = state.events.refresh_guard().await;

        tokio::time::timeout(
            Duration::from_secs(1),
            state.finish_local_unlock(provider.id(), &provider, true),
        )
        .await
        .expect("PAM restore must not wait for the global refresh guard")
        .unwrap();

        let (unlocked, locked) = state.search_items_partition(&HashMap::new()).unwrap();
        assert_eq!(unlocked, vec![state.item_path(provider.id(), "pam-item")]);
        assert!(locked.is_empty());
    }

    #[tokio::test]
    async fn failed_status_does_not_block_unlocking_a_healthy_local_vault() {
        use std::io::Write;
        use std::os::fd::{AsRawFd, FromRawFd};

        let broken = Arc::new(MockProvider {
            sync: Some(Arc::new(MockSync {
                status_fails: true,
                ..Default::default()
            })),
            ..MockProvider::configured("broken", &[])
        });
        let control = Arc::new(MockSync {
            native: true,
            ..Default::default()
        });
        control.locked.store(true, Ordering::SeqCst);
        *control.interactive_local_result.lock().unwrap() = Some(Ok(()));
        let vault = Arc::new(MockProvider {
            sync: Some(Arc::clone(&control)),
            ..MockProvider::configured("vault", &[Capability::KeyWrapping])
        });
        let state = state_with(vec![broken, vault]).await;
        let (master, slave) = crate::tty::tests::openpty_pair();
        // SAFETY: openpty returns two new descriptors owned by this test.
        let (mut master, slave) = unsafe {
            (
                std::fs::File::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        };
        let sink = crate::unlock::CredentialSink::tty(slave.as_raw_fd(), None);
        let results = tokio::select! {
            result = crate::unlock::unlock_interactive(state, &sink, true) => result.unwrap(),
            () = async {
                for _ in 0..100 {
                    writeln!(master, "entered").unwrap();
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            } => panic!("unlock did not finish")
        };
        assert_eq!(results.len(), 2);
        let skipped = results.iter().find(|r| r.provider_id == "broken").unwrap();
        assert!(!skipped.success);
        assert_eq!(skipped.message, "Status unavailable: provider unavailable");
        let healthy = results.iter().find(|r| r.provider_id == "vault").unwrap();
        assert!(healthy.success);
        assert_eq!(control.local_calls.load(Ordering::SeqCst), 1);
        assert_eq!(control.auth_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn local_unlock_cannot_publish_a_subsequently_locked_vault() {
        let (provider, control) = MockProvider::syncable("vault");
        let provider: Arc<dyn Provider> = provider;
        let state = state_with(vec![Arc::clone(&provider)]).await;
        control.locked.store(true, Ordering::SeqCst);
        assert!(
            state
                .finish_local_unlock("vault", &provider, false)
                .await
                .is_err()
        );
        assert!(state.locks.provider_unlocked_at("vault").is_none());
    }

    #[tokio::test]
    async fn general_unlock_never_submits_the_local_password_to_a_remote_provider() {
        use crate::unlock::{CredentialSink, unlock_entered_password};
        use std::{
            io::Write,
            os::{fd::AsRawFd, unix::net::UnixStream},
        };
        let (provider, control) = MockProvider::syncable("remote");
        let provider: Arc<dyn Provider> = provider;
        let state = state_with(vec![Arc::clone(&provider)]).await;
        let (fd, mut terminal) = UnixStream::pair().unwrap();
        terminal.write_all(b"\n").unwrap();
        let sink = CredentialSink::tty(fd.as_raw_fd(), None);
        let result = unlock_entered_password(
            &state,
            &sink,
            vec![crate::unlock::UnlockTarget::new(provider)],
            Some("local-only-secret".to_owned().into()),
            false,
        )
        .await
        .unwrap();
        assert_eq!(control.auth_calls.load(Ordering::SeqCst), 0);
        assert!(!result[0].success);
        assert!(result[0].message.contains("skipped"));
    }

    #[tokio::test]
    async fn interactive_and_targeted_unlock_report_post_auth_sync_outcome() {
        use crate::unlock::{CredentialSink, auth_provider_via, unlock_entered_password};
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        for targeted in [false, true] {
            for relocks in [false, true] {
                let (provider, control) = MockProvider::syncable("work");
                let provider: Arc<dyn Provider> = provider;
                let state = state_with(vec![Arc::clone(&provider)]).await;
                let (error, reason) = if relocks {
                    (
                        ProviderError::AuthFailed,
                        "Replace the saved personal access token",
                    )
                } else {
                    (
                        ProviderError::Unavailable("private response".into()),
                        "Sync quota exceeded",
                    )
                };
                control
                    .sync_results
                    .lock()
                    .unwrap()
                    .push_back(Err(error.with_detail(reason)));
                let (fd, mut terminal) = UnixStream::pair().unwrap();
                let sink = CredentialSink::tty(fd.as_raw_fd(), None);
                terminal.write_all(b"entered\n").unwrap();
                let message = if targeted {
                    let result = auth_provider_via(state, &sink, "work", false).await;
                    assert_eq!(result.is_err(), relocks);
                    match result {
                        Err(error) => error.to_string(),
                        Ok(()) => {
                            drop(fd);
                            let mut output = String::new();
                            terminal.read_to_string(&mut output).unwrap();
                            output
                        }
                    }
                } else {
                    let results = unlock_entered_password(
                        &state,
                        &sink,
                        vec![crate::unlock::UnlockTarget::new(provider)],
                        Some("entered".to_string().into()),
                        false,
                    )
                    .await
                    .unwrap();
                    assert_eq!(results[0].success, !relocks);
                    results[0].message.clone()
                };
                assert!(message.contains(reason), "{message}");
                if relocks {
                    assert!(!message.contains("use the Fixture input"));
                }
                assert_eq!(control.locked.load(Ordering::SeqCst), relocks);
            }
        }
    }

    #[tokio::test]
    async fn sync_diagnostic_is_scoped_to_its_provider_and_successful_sync() {
        let (provider, control) = MockProvider::syncable("mock");
        let (healthy, _) = MockProvider::syncable("healthy");
        let detail = "Proton rejected the saved personal access token";
        control
            .sync_results
            .lock()
            .unwrap()
            .push_back(Err(ProviderError::AuthFailed.with_detail(detail)));
        let provider: Arc<dyn Provider> = provider;
        let healthy: Arc<dyn Provider> = healthy;
        let state = state_with(vec![Arc::clone(&provider), Arc::clone(&healthy)]).await;
        let failure = state.try_sync_provider("mock").await.unwrap_err();
        assert!(failure.to_string().contains(detail));
        assert_eq!(control.lock_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            state.registry.sync_diagnostic(&provider).as_deref(),
            Some(detail)
        );
        assert!(state.registry.sync_diagnostic(&healthy).is_none());
        control.locked.store(false, Ordering::SeqCst);
        state.mark_provider_unlocked("mock");
        assert_eq!(
            state.registry.sync_diagnostic(&provider).as_deref(),
            Some(detail)
        );
        state.sync_provider("mock").await.unwrap();
        assert!(state.registry.sync_diagnostic(&provider).is_none());
    }

    #[tokio::test]
    async fn sync_cooldown_is_shared_by_timer_and_nudges_but_manual_sync_can_recover() {
        let (provider, control) = MockProvider::syncable("mock");
        let (healthy, healthy_control) = MockProvider::syncable("healthy");
        control
            .sync_results
            .lock()
            .unwrap()
            .push_back(Err(ProviderError::Unavailable("temporary outage".into())));
        let state = state_with(vec![provider, healthy]).await;

        assert!(state.try_sync_provider("mock").await.is_err());
        for _ in 0..20 {
            assert!(!state.check_and_sync_provider("mock").await.unwrap());
            assert!(!state.try_sync_provider("mock").await.unwrap());
        }
        assert_eq!(control.sync_calls.load(Ordering::SeqCst), 1);
        assert_eq!(control.check_calls.load(Ordering::SeqCst), 0);
        assert_eq!(control.lock_calls.load(Ordering::SeqCst), 0);
        assert!(state.check_and_sync_provider("healthy").await.unwrap());
        assert_eq!(healthy_control.sync_calls.load(Ordering::SeqCst), 1);

        // An explicit request bypasses the delay and success clears it for
        // subsequent automatic work, including the remote-change check.
        state.sync_provider("mock").await.unwrap();
        assert!(state.check_and_sync_provider("mock").await.unwrap());
        assert_eq!(control.sync_calls.load(Ordering::SeqCst), 3);
        assert_eq!(control.check_calls.load(Ordering::SeqCst), 1);
        assert!(!state.sync_mutex_for("mock").lock().await.has_failures());
    }

    #[tokio::test]
    async fn sync_cooldown_covers_failed_remote_checks_and_unlock_resets_it() {
        let (provider, control) = MockProvider::syncable("mock");
        control
            .check_results
            .lock()
            .unwrap()
            .push_back(Err(ProviderError::Unavailable("check outage".into())));
        let state = state_with(vec![provider]).await;
        assert!(state.check_and_sync_provider("mock").await.is_err());
        assert!(!state.check_and_sync_provider("mock").await.unwrap());
        assert!(!state.try_sync_provider("mock").await.unwrap());
        assert_eq!(control.check_calls.load(Ordering::SeqCst), 1);
        assert_eq!(control.sync_calls.load(Ordering::SeqCst), 0);

        state
            .auth_provider(
                "mock",
                HashMap::from([("password".into(), Zeroizing::new("fixture-password".into()))]),
            )
            .await
            .unwrap();
        assert_eq!(control.sync_calls.load(Ordering::SeqCst), 1);
        assert!(state.check_and_sync_provider("mock").await.unwrap());
        assert_eq!(control.check_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn sync_retries_after_cooldown_even_if_remote_reports_unchanged() {
        let (provider, control) = MockProvider::syncable("mock");
        control
            .check_results
            .lock()
            .unwrap()
            .extend([Ok(false), Ok(false)]);
        let state = state_with(vec![provider]).await;
        assert!(!state.check_and_sync_provider("mock").await.unwrap());
        assert_eq!(control.sync_calls.load(Ordering::SeqCst), 0);

        // Seed a completed failure whose cooldown has already elapsed.
        state
            .sync_mutex_for("mock")
            .lock()
            .await
            .failed(Instant::now() - Duration::from_secs(31), false);
        assert!(state.check_and_sync_provider("mock").await.unwrap());
        assert_eq!(control.sync_calls.load(Ordering::SeqCst), 1);
        assert!(!state.sync_mutex_for("mock").lock().await.has_failures());
    }

    #[tokio::test]
    async fn sync_auth_failure_stops_all_automatic_paths_even_if_lock_fails() {
        for check_failure in [false, true] {
            for lock_fails in [false, true] {
                let (provider, control) = MockProvider::syncable("mock");
                control.lock_fails.store(lock_fails, Ordering::SeqCst);
                if check_failure {
                    control
                        .check_results
                        .lock()
                        .unwrap()
                        .push_back(Err(ProviderError::AuthFailed));
                } else {
                    control
                        .sync_results
                        .lock()
                        .unwrap()
                        .push_back(Err(ProviderError::AuthFailed));
                }
                let state = state_with(vec![provider]).await;
                state.mark_provider_unlocked("mock");
                let result = if check_failure {
                    state.check_and_sync_provider("mock").await
                } else {
                    state.try_sync_provider("mock").await
                };
                assert!(result.unwrap_err().to_string().contains("auth_failed"));
                for _ in 0..3 {
                    assert!(!state.check_and_sync_provider("mock").await.unwrap());
                    assert!(!state.try_sync_provider("mock").await.unwrap());
                }
                assert_eq!(control.lock_calls.load(Ordering::SeqCst), 1);
                assert_eq!(control.locked.load(Ordering::SeqCst), !lock_fails);
                assert_eq!(
                    control.check_calls.load(Ordering::SeqCst),
                    usize::from(check_failure)
                );
                let syncs = usize::from(!check_failure);
                assert_eq!(control.sync_calls.load(Ordering::SeqCst), syncs);
                assert!(
                    !state
                        .sync_mutex_for("mock")
                        .lock()
                        .await
                        .ready(Instant::now() + Duration::from_secs(86_400),)
                );

                state
                    .auth_provider(
                        "mock",
                        HashMap::from([(
                            "password".into(),
                            Zeroizing::new("fixture-password".into()),
                        )]),
                    )
                    .await
                    .unwrap();
                assert_eq!(control.sync_calls.load(Ordering::SeqCst), syncs + 1);
                assert!(!control.locked.load(Ordering::SeqCst));
            }
        }
    }

    #[tokio::test]
    async fn sync_coalesces_checks_and_nudges_until_failure_sets_cooldown() {
        let (provider, control) = MockProvider::syncable("mock");
        control.block_sync.store(true, Ordering::SeqCst);
        control
            .sync_results
            .lock()
            .unwrap()
            .push_back(Err(ProviderError::Unavailable("delayed failure".into())));
        let state = state_with(vec![provider]).await;
        let background_state = Arc::clone(&state);
        let first = tokio::spawn(async move { background_state.try_sync_provider("mock").await });
        tokio::time::timeout(Duration::from_secs(5), control.sync_started.notified())
            .await
            .unwrap();
        assert!(!state.check_and_sync_provider("mock").await.unwrap());
        assert!(!state.try_sync_provider("mock").await.unwrap());
        assert_eq!(control.check_calls.load(Ordering::SeqCst), 0);
        assert_eq!(control.sync_calls.load(Ordering::SeqCst), 1);

        control.sync_resume.notify_one();
        assert!(first.await.unwrap().is_err());
        assert!(!state.check_and_sync_provider("mock").await.unwrap());
        assert!(!state.try_sync_provider("mock").await.unwrap());
        assert_eq!(control.check_calls.load(Ordering::SeqCst), 0);
        assert_eq!(control.sync_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn standard_error_mapping_preserves_extension_sentinels() {
        use zbus::DBusError;
        assert_eq!(
            map_provider_error_ss(ProviderError::NotFound)
                .name()
                .as_str(),
            "org.freedesktop.Secret.Error.NoSuchObject"
        );
        assert_eq!(
            map_provider_error_ss(ProviderError::InvalidInput("fixture".into()))
                .name()
                .as_str(),
            "org.freedesktop.DBus.Error.InvalidArgs"
        );
        for (error, sentinel) in [
            (ProviderError::Locked, "locked"),
            (ProviderError::NotFound, "not found"),
            (ProviderError::AuthFailed, "auth_failed"),
            (ProviderError::RegistrationRequired, "registration_required"),
            (
                ProviderError::TwoFactorRequired { methods: vec![] },
                "two_factor_required",
            ),
        ] {
            let mapped = map_provider_error(error);
            assert_eq!(mapped.name().as_str(), "org.freedesktop.DBus.Error.Failed");
            assert_eq!(mapped.description(), Some(sentinel));
        }
    }

    #[tokio::test]
    async fn capability_set_selection_routes_by_full_set() {
        use rosec_core::Capability::{Fido2, Ssh, Write};
        // Three providers: write-only, write+fido2, fido2-only (read).
        let write_only: Arc<dyn Provider> = Arc::new(MockProvider::configured("wonly", &[Write]));
        let write_fido2: Arc<dyn Provider> =
            Arc::new(MockProvider::configured("wfido", &[Write, Fido2]));
        let fido2_read: Arc<dyn Provider> = Arc::new(MockProvider::configured("rfido", &[Fido2]));
        let state = state_with(vec![
            write_only.clone(),
            write_fido2.clone(),
            fido2_read.clone(),
        ])
        .await;

        // makeCredential target: must have BOTH Write and Fido2 — the
        // write-only provider (first in order) is skipped.
        assert_eq!(state.fido2_write_provider().unwrap().id(), "wfido");

        // Read/registry side: every Fido2 provider, regardless of Write.
        let read_ids: Vec<_> = state
            .fido2_providers()
            .iter()
            .map(|p| p.id().to_string())
            .collect();
        assert_eq!(read_ids, vec!["wfido", "rfido"]);

        // Plain writes still pick the first Write provider (unchanged).
        assert_eq!(state.write_provider().unwrap().id(), "wonly");

        // A set nobody satisfies resolves to None.
        assert!(state.select_provider(&[Write, Ssh], None).is_none());
    }

    fn meta(id: &str, label: &str, locked: bool) -> ItemMeta {
        ItemMeta {
            id: id.to_string(),
            provider_id: "mock".to_string(),
            label: label.to_string(),
            attributes: Attributes::new(),
            created: None,
            modified: None,
            locked,
            attribute_hashes: None,
        }
    }

    #[tokio::test]
    async fn committed_changes_replay_without_dbus_types() {
        use rosec_core::changes::ChangesSince;
        let state = new_state(vec![meta("item-1", "one", false)]).await;
        state.rebuild_cache().await.unwrap();
        let mut receiver = state.subscribe_changes();
        let before = *receiver.borrow_and_update();
        state.patch_cached_item(
            &state.item_path("mock", "item-1"),
            Some("renamed"),
            None,
            None,
        );
        receiver.changed().await.unwrap();
        match state.changes_since(before) {
            ChangesSince::Batches(batches) => {
                assert_eq!(batches.len(), 1);
                assert_eq!(batches[0].changed[0].item_id, "item-1");
            }
            _ => panic!("unexpected lag"),
        }
        let before_lock = *receiver.borrow_and_update();
        state.mark_provider_locked_in_cache("mock");
        assert!(
            matches!(state.changes_since(before_lock), ChangesSince::Batches(b) if b.len() == 2)
        );
    }

    #[tokio::test]
    async fn search_partitions_locked() {
        let items = vec![meta("item-1", "one", false), meta("item-2", "two", true)];
        let state = new_state(items).await;
        let resolved = match state.resolve_items(Some(HashMap::new()), None).await {
            Ok(result) => result,
            Err(err) => panic!("resolve_items failed: {err}"),
        };
        let mut unlocked = Vec::new();
        let mut locked = Vec::new();
        for (path, item) in resolved {
            if item.locked {
                locked.push(path);
            } else {
                unlocked.push(path);
            }
        }
        assert_eq!(unlocked.len(), 1);
        assert_eq!(locked.len(), 1);
        assert!(unlocked[0].starts_with("/org/freedesktop/secrets/collection/default/"));
        assert!(locked[0].starts_with("/org/freedesktop/secrets/collection/default/"));
    }

    #[tokio::test]
    async fn circuit_breaker_quarantines_after_threshold_failures() {
        let state = new_state(vec![]).await;
        // Below threshold: never quarantined.
        for _ in 0..(QUARANTINE_THRESHOLD - 1) {
            state.record_provider_failure("mock");
            assert!(!state.is_provider_quarantined("mock"));
        }
        // Hitting the threshold puts the provider in quarantine.
        state.record_provider_failure("mock");
        assert!(state.is_provider_quarantined("mock"));
    }

    #[tokio::test]
    async fn circuit_breaker_success_clears_quarantine() {
        let state = new_state(vec![]).await;
        for _ in 0..QUARANTINE_THRESHOLD {
            state.record_provider_failure("mock");
        }
        assert!(state.is_provider_quarantined("mock"));
        state.record_provider_success("mock");
        assert!(!state.is_provider_quarantined("mock"));
    }

    #[tokio::test]
    async fn circuit_breaker_isolates_providers() {
        let state = new_state(vec![]).await;
        for _ in 0..QUARANTINE_THRESHOLD {
            state.record_provider_failure("misbehaving");
        }
        assert!(state.is_provider_quarantined("misbehaving"));
        assert!(!state.is_provider_quarantined("healthy"));
    }

    /// Regression: after `auto_lock` flips cache items to `locked=true`, a
    /// subsequent `mark_provider_unlocked` must flip them back.  Without this,
    /// `Item.is_locked()` keeps reading stale `locked=true` from the cache
    /// after the provider has actually unlocked, and `GetSecret` returns
    /// `IsLocked` until the next periodic rebuild — which libsecret clients
    /// (e.g. Chromium safe storage) interpret as "secret missing" and react
    /// to by regenerating and overwriting.
    #[tokio::test]
    async fn unlock_clears_cache_locked_flags() {
        let items = vec![meta("item-1", "one", false)];
        let state = new_state(items).await;

        // Populate the cache via the normal rebuild path.
        state.rebuild_cache().await.expect("initial rebuild");
        {
            let cache = state.cache.items.lock().unwrap();
            assert!(
                cache.values().any(|m| m.provider_id == "mock" && !m.locked),
                "after rebuild cache should hold the mock item as unlocked"
            );
        }

        // Simulate auto-lock: items get flipped to locked=true in the cache.
        state.mark_provider_locked_in_cache("mock");
        {
            let cache = state.cache.items.lock().unwrap();
            assert!(
                cache.values().all(|m| m.provider_id != "mock" || m.locked),
                "after mark_provider_locked_in_cache all mock items must be locked"
            );
        }

        // The fix under test: mark_provider_unlocked must flip them back.
        state.mark_provider_unlocked("mock");
        {
            let cache = state.cache.items.lock().unwrap();
            assert!(
                cache.values().all(|m| m.provider_id != "mock" || !m.locked),
                "after mark_provider_unlocked all mock items must be unlocked"
            );
        }
    }

    #[tokio::test]
    async fn auth_provider_populates_cache_when_sync_unsupported() {
        let items = vec![
            meta("signal-key", "Chromium Safe Storage", false),
            meta("chrome-key", "Chrome Safe Storage", false),
        ];
        let state = new_state(items).await;

        {
            let cache = state.cache.items.lock().unwrap();
            assert!(cache.is_empty());
        }
        let (unlocked, locked) = state
            .search_items_partition(&HashMap::new())
            .expect("search_items_partition");
        assert!(unlocked.is_empty() && locked.is_empty());

        let mut fields = HashMap::new();
        fields.insert(
            "password".to_string(),
            Zeroizing::new("test-password".to_string()),
        );
        state
            .auth_provider("mock", fields)
            .await
            .expect("auth_provider");

        let (unlocked, locked) = state
            .search_items_partition(&HashMap::new())
            .expect("search_items_partition");
        assert_eq!(unlocked.len(), 2, "unlocked={unlocked:?} locked={locked:?}");
        assert!(locked.is_empty(), "locked={locked:?}");
    }

    /// Item writes publish revisions without a daemon-specific callback.
    #[tokio::test]
    async fn item_writes_publish_committed_changes() {
        let state = new_state(vec![]).await;
        let mut revisions = state.events.subscribe();
        let path = "/org/freedesktop/secrets/collection/default/item_create";
        state
            .insert_created_item(path, meta("new-item", "New", false))
            .await
            .unwrap();
        assert!(revisions.has_changed().unwrap());
        revisions.borrow_and_update();
        state.patch_cached_item(path, Some("Renamed"), None, None);
        assert!(revisions.has_changed().unwrap());
        revisions.borrow_and_update();
        state.remove_deleted_item(path);
        assert!(revisions.has_changed().unwrap());
        assert!(state.change_snapshot().1.is_empty());
    }

    #[tokio::test]
    async fn replacing_secret_with_identical_metadata_still_publishes() {
        let state = new_state(vec![]).await;
        let path = "/org/freedesktop/secrets/collection/default/same";
        let item = meta("same", "Same", false);
        state.insert_created_item(path, item.clone()).await.unwrap();
        let revision = state.change_snapshot().0;
        state.insert_created_item(path, item).await.unwrap();
        assert!(state.change_snapshot().0 > revision);
    }

    #[tokio::test]
    async fn get_secrets_requires_valid_session() {
        let items = vec![meta("item-1", "one", false)];
        let state = new_state(items).await;
        let resolved = match state.resolve_items(Some(HashMap::new()), None).await {
            Ok(result) => result,
            Err(err) => panic!("resolve_items failed: {err}"),
        };
        let path = resolved.first().map(|(p, _)| p.clone()).expect("item path");

        // Invalid session should error
        let invalid = state.ensure_session("invalid");
        assert!(invalid.is_err());

        // Open session via SessionManager directly
        let session = match state
            .sessions
            .open_session("plain", &zbus::Variant::from(""))
        {
            Ok((_, path)) => path,
            Err(err) => panic!("open_session failed: {err}"),
        };
        state.ensure_session(&session).expect("valid session");

        // Retrieve the secret for the resolved item
        let aes_key = state
            .sessions
            .get_session_key(&session)
            .expect("session key lookup");
        let item_meta = &resolved[0].1;
        let provider = state
            .provider_by_id(&item_meta.provider_id)
            .expect("provider");
        let secret = rosec_core::primary_secret(&*provider, &item_meta.id)
            .await
            .expect("primary_secret");
        let value = crate::service::build_secret_value(
            &session,
            &rosec_core::SecretValue::text(secret),
            aes_key.as_deref(),
        )
        .expect("build_secret_value");

        // Verify we got a valid secret tuple (session, params, value, content_type)
        let _path_str = path; // just ensure the path was resolved
        // The value should be a tuple with 4 fields
        assert!(
            !value.2.is_empty(),
            "secret value bytes should not be empty"
        );
    }

    // -----------------------------------------------------------------------
    // resolve_primary_secret tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn resolve_primary_secret_uses_return_attr_pattern() {
        // rich-item has password + totp; default patterns match "password" first.
        let state = new_state(vec![meta("rich-item", "rich", false)]).await;
        let provider = state.provider_by_id("mock").expect("mock provider");
        let secret = state
            .resolve_primary_secret(provider, "rich-item")
            .await
            .expect("resolve should succeed");
        assert_eq!(secret.as_slice(), b"rich-password");
    }

    #[tokio::test]
    async fn resolve_primary_secret_falls_back_to_primary_secret() {
        // plain-item has no return_attr match → falls back to primary_secret().
        let state = new_state(vec![meta("plain-item", "plain", false)]).await;
        let provider = state.provider_by_id("mock").expect("mock provider");
        let secret = state
            .resolve_primary_secret(provider, "plain-item")
            .await
            .expect("resolve should succeed via fallback");
        assert_eq!(secret.as_slice(), b"secret-plain-item");
    }

    #[tokio::test]
    async fn resolve_primary_secret_custom_pattern_selects_totp() {
        // Configure the state with totp as the first return_attr for "mock".
        let provider = Arc::new(MockProvider::new(vec![meta("rich-item", "rich", false)]));
        let router = Arc::new(Router::new(RouterConfig {
            dedup_strategy: rosec_core::DedupStrategy::Newest,
            dedup_time_fallback: rosec_core::DedupTimeFallback::Created,
        }));
        let sessions = Arc::new(SessionManager::new());
        let conn = match Connection::session().await {
            Ok(conn) => conn,
            Err(err) => panic!("session bus failed: {err}"),
        };
        let mut map = HashMap::new();
        map.insert("mock".to_string(), vec!["totp".to_string()]);
        let state = Arc::new(ServiceState::new_with_return_attr(
            vec![provider],
            router,
            sessions,
            conn,
            tokio::runtime::Handle::current(),
            map,
        ));
        let provider = state.provider_by_id("mock").expect("mock provider");
        let secret = state
            .resolve_primary_secret(provider, "rich-item")
            .await
            .expect("resolve should return totp");
        assert_eq!(secret.as_slice(), b"JBSWY3DPEHPK3PXP");
    }

    // -----------------------------------------------------------------------
    // provider_and_id_for_path tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn provider_and_id_for_path_resolves_cached_item() {
        let items = vec![meta("item-1", "one", false)];
        let state = new_state(items).await;
        // Populate the cache.
        state
            .resolve_items(Some(HashMap::new()), None)
            .await
            .expect("cache");
        // Find the path we assigned.
        let path = {
            let guard = state.cache.items.lock().expect("items lock");
            guard.keys().next().cloned().expect("at least one item")
        };
        let (provider, item_id) = state
            .provider_and_id_for_path(&path)
            .expect("should resolve");
        assert_eq!(provider.id(), "mock");
        assert_eq!(item_id, "item-1");
    }

    #[tokio::test]
    async fn provider_and_id_for_path_errors_on_unknown_path() {
        let state = new_state(vec![]).await;
        let result = state.provider_and_id_for_path("/nonexistent/path");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // search_items_glob tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn search_items_glob_matches_name() {
        let items = vec![
            meta("a", "Alpha Item", false),
            meta("b", "Beta Thing", false),
        ];
        let state = new_state(items).await;
        state
            .resolve_items(Some(HashMap::new()), None)
            .await
            .expect("cache");

        let mut attrs = HashMap::new();
        attrs.insert("name".to_string(), "Alpha*".to_string());
        let (unlocked, locked) = state.search_items_glob(&attrs).expect("glob search");
        assert_eq!(unlocked.len(), 1);
        assert!(locked.is_empty());
    }

    #[tokio::test]
    async fn glob_matches_labels_and_checks_sidecar_key_presence() {
        let mut unlocked = meta("a", "Alpha", false);
        unlocked.attributes.insert("user".into(), "alice".into());
        let mut locked = meta("b", "Alpine", true);
        locked.attribute_hashes = Some(Attributes::from([("user".into(), "hash".into())]));
        let state = new_state(vec![unlocked, locked]).await;
        assert_eq!(state.refresh_cache().await.unwrap(), 2);
        let mut attrs = Attributes::from([
            ("name".into(), "Al*".into()),
            ("user".into(), "a?ice".into()),
        ]);
        let (open, closed) = state.search_items_glob_partition(&attrs).unwrap();
        assert_eq!((open.len(), closed.len()), (1, 1));
        attrs.insert("user".into(), "bob".into());
        assert_eq!(state.search_items_glob(&attrs).unwrap(), (vec![], closed));
        attrs.insert("absent".into(), "*".into());
        assert_eq!(state.search_items_glob(&attrs).unwrap(), (vec![], vec![]));
    }

    #[tokio::test]
    async fn search_items_glob_empty_returns_all() {
        let items = vec![meta("a", "Alpha", false), meta("b", "Beta", true)];
        let state = new_state(items).await;
        state
            .resolve_items(Some(HashMap::new()), None)
            .await
            .expect("cache");

        let (unlocked, locked) = state
            .search_items_glob(&HashMap::new())
            .expect("glob search");
        assert_eq!(unlocked.len(), 1);
        assert_eq!(locked.len(), 1);
    }
}
