#[cfg(feature = "private-socket")]
mod bus;
mod deferred_provider;
mod fido2;
mod fido2_ceremony;
mod prompt;
mod ssh;
mod totp;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use notify::Watcher;
use rosec_core::config::Config;
use rosec_core::router::{Router, RouterConfig};
use rosec_core::{Capability, Provider};
use rosec_secret_service::server::register_objects_with_full_config;
use rosec_secret_service::session::SessionManager;
use zbus::fdo::RequestNameFlags;

/// Wire up the tracing subscriber stack. With `--features=console`, also
/// install the `console-subscriber` layer so `tokio-console` can attach
/// to inspect runtime task state. Without it, this is the same env-filter
/// + fmt subscriber as before.
fn init_tracing() {
    use tracing_subscriber::prelude::*;

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,fuser=warn,extism::plugin=warn".into());

    let registry = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer().with_filter(env_filter));

    #[cfg(feature = "console")]
    let registry = registry.with(console_subscriber::spawn());

    registry.init();
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        // Print the error chain cleanly without a stack backtrace.
        // anyhow chains are displayed as "cause: context" lines; the first
        // line is always the outermost message.
        eprintln!("error: {e}");
        for cause in e.chain().skip(1) {
            eprintln!("  caused by: {cause}");
        }
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    // Parse --version / --help before initialising tracing so that `--version`
    // output is not polluted by log lines on stdout.
    let config_path = parse_config_path();

    init_tracing();

    tracing::info!("rosecd v{}", env!("CARGO_PKG_VERSION"));

    // Security hardening: PR_SET_DUMPABLE=0 + mlockall. NoNewPrivs is
    // intentionally NOT set here — fusermount3 is setuid root, and rosecd
    // spawns it to mount the SSH and TOTP FUSE filesystems.
    rosec_core::sandbox::harden_setuid_capable();

    let mut config = load_config(&config_path)?;
    rosec_core::config::check_local_vault_path_conflicts(&config).map_err(anyhow::Error::msg)?;
    // Discover WASM plugins from system and user directories.
    let plugin_registry = rosec_wasm::discovery::scan_plugins(
        config.service.wasm_prefer,
        config.service.wasm_verify,
        &config.service.wasm_trusted_key,
    );

    let policy_for = |kind: &str| plugin_registry.get(kind).map(|p| &p.policy);
    let blocked_cache_policies = rosec_wasm::enrollment::prepare_daemon_cache_policy(
        &config_path,
        &config,
        &policy_for,
        None,
    )?;
    if let Err(error) =
        rosec_wasm::enrollment::reconcile_with_policies(&config_path, &mut config, &policy_for)
    {
        tracing::warn!(%error, "will retry provider enrollment cleanup");
    }
    tracing::info!("loaded config from {}", config_path.display());
    tracing::info!(
        "local vaults: {}, external providers: {}",
        config.provider.iter().filter(|e| e.kind == "local").count(),
        config.provider.iter().filter(|e| e.kind != "local").count()
    );

    let router_config = RouterConfig {
        dedup_strategy: config.service.dedup_strategy,
        dedup_time_fallback: config.service.dedup_time_fallback,
    };
    let router = Arc::new(Router::new(router_config));
    let sessions = Arc::new(SessionManager::new());

    let mut loader = ProviderLoader {
        registry: plugin_registry,
        pending_enrollments: HashMap::new(),
        blocked_cache_policies,
    };
    let providers = build_providers(&config_path, &config, &mut loader).await?;

    let return_attr_map: std::collections::HashMap<String, Vec<String>> = config
        .provider
        .iter()
        .filter_map(|entry| {
            entry
                .return_attr
                .as_ref()
                .map(|patterns| (entry.id.clone(), patterns.clone()))
        })
        .collect();

    let collection_map: std::collections::HashMap<String, String> = config
        .provider
        .iter()
        .filter_map(|entry| {
            entry
                .collection
                .as_ref()
                .map(|col| (entry.id.clone(), col.clone()))
        })
        .collect();

    // Establish the D-Bus connection.  With the `private-socket` feature,
    // this tries the session bus first and falls back to an embedded private
    // bus broker when the session bus is unavailable (e.g. during initial
    // login).  Without the feature, this is a direct session bus connection.
    #[cfg(feature = "private-socket")]
    let (conn, bus_mode, bus_config) = {
        let bus_config = parse_bus_config();
        let (conn, mode) = bus::establish_connection(&bus_config).await?;
        (conn, mode, bus_config)
    };
    #[cfg(not(feature = "private-socket"))]
    let conn = zbus::Connection::session().await?;

    let state = register_objects_with_full_config(
        &conn,
        providers,
        router,
        sessions,
        return_attr_map,
        collection_map,
        config.prompt.clone(),
        config.clone(),
    )
    .await?;

    state.set_config_path(config_path.clone());
    let state_dir = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")));
    if let Some(state_dir) = state_dir {
        state.set_collection_metadata_path(
            rosec_secret_service::ServiceState::collection_metadata_path(&state_dir, &config_path)?,
        );
    }
    state.reload_collections(&config).await?;

    // Populate the cache before claiming the bus name so the first
    // SearchItems sees sidecar entries — otherwise Chromium-based clients
    // race in, read empty, and overwrite their libsecret entries.
    if let Err(e) = state.refresh_cache().await {
        tracing::warn!(error = %e, "initial cache rebuild failed");
    }

    // Claim the well-known bus name so clients can discover us.
    // Use DoNotQueue so a second instance fails immediately instead of silently
    // waiting in the D-Bus name queue until the first instance exits.
    // If another process already owns it, report who it is before exiting.
    if let Err(e) = conn
        .request_name_with_flags("org.freedesktop.secrets", RequestNameFlags::DO_NOT_QUEUE)
        .await
    {
        let owner_info = bus_name_owner_info(&conn, "org.freedesktop.secrets").await;
        anyhow::bail!("cannot claim org.freedesktop.secrets: {e}\n{owner_info}");
    }

    // Claim the portal bus name so xdg-desktop-portal can discover us.
    // Non-fatal: the portal works without its own name if rosecd already owns
    // org.freedesktop.secrets, but having a dedicated name is cleaner.
    if let Err(e) = conn
        .request_name_with_flags(
            "org.freedesktop.impl.portal.desktop.rosec",
            RequestNameFlags::DO_NOT_QUEUE,
        )
        .await
    {
        tracing::warn!("could not claim portal bus name: {e}");
    }

    // Start the SSH agent and FUSE filesystem.  Returns None if disabled by
    // config, XDG_RUNTIME_DIR is unset, or FUSE is unavailable — the daemon
    // continues without SSH agent support.
    let ssh_manager: Option<Arc<ssh::SshManager>> = if config.service.ssh_fuse {
        let state_for_ssh = Arc::clone(&state);
        let confirm_cb = ssh::build_confirm_callback(move || {
            let cfg = state_for_ssh.live_config();
            (
                cfg.prompt.clone(),
                cfg.sandbox.clone(),
                state_for_ssh.conn(),
            )
        });
        ssh::SshManager::start(confirm_cb).await.map(Arc::new)
    } else {
        tracing::info!("SSH FUSE disabled by config (ssh_fuse = false)");
        None
    };

    // Start the TOTP FUSE filesystem.  Returns None if disabled by config,
    // XDG_RUNTIME_DIR is unset, or FUSE is unavailable.
    let totp_manager: Option<Arc<totp::TotpManager>> = if config.service.totp_fuse {
        totp::TotpManager::start().map(Arc::new)
    } else {
        tracing::info!("TOTP FUSE disabled by config (totp_fuse = false)");
        None
    };

    // FIDO2 passkey registry — index of stored passkeys, rebuilt on
    // unlock/sync like the SSH/TOTP managers. Opt-in (needs the privileged
    // rosec-uhid broker); the CTAP2 ceremony frontend consumes this index.
    let fido2_registry: Option<Arc<fido2::Fido2Registry>> = if config.service.fido2 {
        Some(Arc::new(fido2::Fido2Registry::new()))
    } else {
        tracing::info!("FIDO2 frontend disabled by config (fido2 = false)");
        None
    };

    // Start logind watcher unconditionally — it always subscribes to all
    // signals and checks the live config flags on each arrival.  This means
    // enabling on_session_lock or on_logout in the config takes effect
    // immediately without a restart.
    {
        let logind_state = Arc::clone(&state);
        let logind_ssh = ssh_manager.clone();
        let logind_totp = totp_manager.clone();
        tokio::spawn(async move {
            if let Err(e) = logind_watcher(logind_state, logind_ssh, logind_totp).await {
                tracing::warn!("logind watcher exited: {e}");
            }
        });
    }

    wire_provider_callbacks(&state, &ssh_manager, &totp_manager, &fido2_registry);

    // Mount the FUSE filesystems and load any provider already unlocked at
    // startup (e.g. PAM auto-unlock that raced ahead of the callbacks above);
    // otherwise loading would wait for a later unlock/sync event (issue #25).
    {
        let providers = state.providers_ordered();
        if let Some(ref sm) = ssh_manager {
            sm.rebuild(&providers).await;
        }
        if let Some(ref tm) = totp_manager {
            tm.rebuild(&providers).await;
        }
        if let Some(ref fr) = fido2_registry {
            fr.rebuild(&state.fido2_providers()).await;
        }
    }

    if let Some(manager) = &ssh_manager {
        let state = Arc::downgrade(&state);
        let manager = Arc::clone(manager);
        let revisions = state.upgrade().map(|s| s.events.subscribe());
        if let Some(revisions) = revisions {
            tokio::spawn(rosec_events::run_consumer(revisions, move || {
                let state = state.clone();
                let manager = Arc::clone(&manager);
                async move {
                    let state = state.upgrade()?;
                    Some(manager.rebuild(&state.providers_ordered()).await)
                }
            }));
        }
    }

    if let Some(manager) = &totp_manager {
        let state = Arc::downgrade(&state);
        let manager = Arc::clone(manager);
        let revisions = state.upgrade().map(|s| s.events.subscribe());
        if let Some(revisions) = revisions {
            tokio::spawn(rosec_events::run_consumer(revisions, move || {
                let state = state.clone();
                let manager = Arc::clone(&manager);
                async move {
                    let state = state.upgrade()?;
                    Some(manager.rebuild(&state.providers_ordered()).await)
                }
            }));
        }
    }

    if let Some(manager) = &fido2_registry {
        let state = Arc::downgrade(&state);
        let manager = Arc::clone(manager);
        let revisions = state.upgrade().map(|s| s.events.subscribe());
        if let Some(revisions) = revisions {
            tokio::spawn(rosec_events::run_consumer(revisions, move || {
                let state = state.clone();
                let manager = Arc::clone(&manager);
                async move {
                    let state = state.upgrade()?;
                    Some(manager.rebuild(&state.fido2_providers()).await)
                }
            }));
        }
    }

    // FIDO2 virtual authenticator: connect to the broker, take the device, and
    // serve CTAP2 ceremonies. Retries the broker handshake so the daemon
    // survives the broker being (re)started; each loop returns when the device
    // closes.
    if let Some(ref fr) = fido2_registry {
        let loop_state = Arc::clone(&state);
        let loop_registry = Arc::clone(fr);
        tokio::spawn(async move {
            let mut warned_legacy_broker = false;
            loop {
                fido2_ceremony::run_event_loop(
                    Arc::clone(&loop_state),
                    Arc::clone(&loop_registry),
                    &mut warned_legacy_broker,
                )
                .await;
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        });
    }

    // Config file watcher — hot-reload providers when config.toml changes.
    {
        let watch_state = Arc::clone(&state);
        let watch_path = config_path.clone();
        let initial_config = config.clone();
        let watch_ssh = ssh_manager.clone();
        let watch_totp = totp_manager.clone();
        let watch_fido2 = fido2_registry.clone();
        tokio::spawn(async move {
            if let Err(e) = config_watcher(
                watch_state,
                watch_path,
                initial_config,
                watch_ssh,
                watch_totp,
                watch_fido2,
                loader,
            )
            .await
            {
                tracing::warn!("config watcher exited: {e}");
            }
        });
    }

    tokio::spawn(background_sync_loop(Arc::clone(&state)));
    let revisions = state.subscribe_changes();
    tokio::spawn(inventory_refresh_loop(Arc::clone(&state), revisions));

    // Auto-lock policy background task.
    // Reads autolock settings from live_config on every tick so changes to the
    // config file take effect without a restart.  Each provider is evaluated
    // independently against its effective policy (global defaults merged with
    // any per-provider/per-vault overrides).
    let autolock_state = Arc::clone(&state);
    let autolock_ssh = ssh_manager.clone();
    let autolock_totp = totp_manager.clone();
    tokio::spawn(autolock_loop(autolock_state, autolock_ssh, autolock_totp));

    let bus_closed = async {
        // Follow migration before watching the serving connection. A failed name
        // claim leaves the private broker active.
        #[cfg(feature = "private-socket")]
        if let bus::BusMode::Private {
            ref socket_path, ..
        } = bus_mode
        {
            if bus_config.no_migrate {
                tracing::info!(
                    socket = %socket_path.display(),
                    "rosecd ready on private bus (migration disabled)"
                );
            } else {
                tracing::info!(
                    socket = %socket_path.display(),
                    interval_ms = bus_config.migrate_interval.as_millis() as u64,
                    "rosecd ready on private bus, watching for session bus"
                );
                tokio::select! {
                    _ = conn.closed() => return,
                    _ = bus::session_bus_watcher(Arc::clone(&state), bus_config.migrate_interval) => {}
                }
            }
        } else {
            tracing::info!("rosecd ready on session bus");
        }

        #[cfg(not(feature = "private-socket"))]
        tracing::info!("rosecd ready on session bus");

        state.conn().closed().await;
    };
    tokio::select! {
        _ = shutdown_signal() => tracing::info!("received shutdown signal"),
        _ = bus_closed => tracing::info!("serving D-Bus connection closed"),
    }
    tracing::info!("locking all providers before exit");
    if let Some(ref sm) = ssh_manager {
        sm.clear();
    }
    if let Some(ref tm) = totp_manager {
        tm.clear();
    }
    // Explicitly lock all providers so decrypted state is zeroed before the
    // process exits.  Errors are logged but not fatal — the process is exiting
    // anyway and Zeroizing<> drop impls will still run.
    if let Err(e) = state.auto_lock().await {
        tracing::warn!("lock-on-exit failed: {e}");
    }
    tracing::info!("all providers locked, exiting");
    Ok(())
}

/// Background sync loop: periodically checks each unlocked provider for remote
/// changes and syncs when needed. Inventory reconciliation runs separately.
///
/// **Per-provider scheduling:** Each provider tracks its own last-checked
/// timestamp.  The loop ticks every [`SYNC_TICK_SECS`] seconds and only
/// processes providers whose effective interval has elapsed.
///
/// **Accelerated cached-mode retry:** When a provider is in cached mode
/// (operating from its offline cache), the effective interval is
/// `refresh_interval_secs × cache_sync_modifier` (default 0.2, i.e. 5×
/// more frequent).  Once a sync succeeds and clears the `cached` flag, the
/// provider reverts to its normal interval on the next tick. Failures also
/// enforce a shared retry cooldown (30 seconds, doubling to 5 minutes),
/// including for remote notification nudges.
///
/// Both `refresh_interval_secs` and `cache_sync_modifier` are read from
/// live config on every tick, so config changes take effect without a restart.
const SYNC_TICK_SECS: u64 = 5;

async fn background_sync_loop(state: Arc<rosec_secret_service::ServiceState>) {
    use futures_util::StreamExt as _;
    use rosec_secret_service::state::PROVIDER_REFRESH_CONCURRENCY;
    use std::collections::HashMap;
    use std::time::Instant;

    // Per-provider tracking: last time we checked, and per-provider failure
    // counter for log suppression.
    let mut last_checked: HashMap<String, Instant> = HashMap::new();
    let mut provider_failures: HashMap<String, u32> = HashMap::new();

    loop {
        tokio::time::sleep(tokio::time::Duration::from_secs(SYNC_TICK_SECS)).await;

        let config = state.live_config();
        let base_interval_secs = config.service.refresh_interval_secs.unwrap_or(60);
        let now = Instant::now();
        let mut due = Vec::new();

        for provider in state.providers_ordered() {
            let provider_id = provider.id().to_string();

            // Skip providers that don't support sync — avoids pointless
            // check_remote_changed / sync cycles for read-only backends
            // like gnome-keyring.
            if !provider.capabilities().contains(&Capability::Sync) {
                continue;
            }

            let status = match provider.status().await {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!(provider = %provider_id, error = %e, "status check failed, skipping");
                    continue;
                }
            };

            if status.locked {
                tracing::debug!(provider = %provider_id, "background: provider locked, skipping sync");
                // Reset last-checked so that when it unlocks, we check
                // immediately rather than waiting a full interval.
                last_checked.remove(&provider_id);
                continue;
            }

            let fraction = if status.cached {
                config
                    .provider
                    .iter()
                    .find(|e| e.id == provider_id)
                    .map_or(0.2, |e| e.effective_cache_sync_modifier())
            } else {
                1.0
            };
            let effective_secs = (base_interval_secs as f64 * fraction)
                .ceil()
                .max(SYNC_TICK_SECS as f64) as u64;

            // Check whether enough time has elapsed since last check.
            // First iteration or just unlocked → no entry → check immediately.
            if let Some(&last) = last_checked.get(&provider_id)
                && now.duration_since(last).as_secs() < effective_secs
            {
                continue;
            }

            last_checked.insert(provider_id.clone(), now);

            if status.cached {
                tracing::debug!(
                    provider = %provider_id,
                    effective_interval_secs = effective_secs,
                    "background: provider cached, using accelerated sync interval"
                );
            }

            due.push((provider_id, status.cached));
        }

        // Keep the retry gate shared with notification nudges. Overlap remote
        // calls within this tick and apply their results in provider order.
        let state = &state;
        let mut checks = futures_util::stream::iter(due)
            .map(|(id, cached)| async move {
                let result = state.check_and_sync_provider(&id).await;
                (id, cached, result)
            })
            .buffered(PROVIDER_REFRESH_CONCURRENCY);
        while let Some((provider_id, cached, result)) = checks.next().await {
            match result {
                Ok(true) => {
                    tracing::debug!(provider = %provider_id, "background: sync ok");
                    provider_failures.remove(&provider_id);
                    if cached {
                        tracing::info!(provider = %provider_id,
                            "provider recovered from cached mode after successful sync");
                    }
                }
                Ok(false) => {
                    tracing::debug!(provider = %provider_id,
                        "background: sync skipped (unchanged, busy, locked, or retry delayed)");
                }
                Err(e) => {
                    let pf = provider_failures.entry(provider_id.clone()).or_insert(0);
                    log_background_failure(pf, Some(&provider_id), "check/sync", &e);
                }
            }
        }
    }
}

/// Confirmed changes wake reconciliation immediately. Periodic reconciliation
/// still discovers changes from providers without notifications. Consume wakeups
/// before refreshing: a concurrent mutation must remain pending for another pass.
const INVENTORY_RECONCILE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

async fn inventory_refresh_loop(
    state: Arc<rosec_secret_service::ServiceState>,
    mut revisions: tokio::sync::watch::Receiver<u64>,
) {
    let mut failures = 0;
    loop {
        if !wait_for_inventory_refresh(&mut revisions, INVENTORY_RECONCILE_INTERVAL).await {
            return;
        }
        match state.refresh_cache().await {
            Ok(count) => {
                tracing::debug!("background cache rebuild: {count} items");
                failures = 0;
            }
            Err(err) => log_background_failure(&mut failures, None, "cache rebuild", &err),
        }
    }
}

async fn wait_for_inventory_refresh(
    revisions: &mut tokio::sync::watch::Receiver<u64>,
    fallback: std::time::Duration,
) -> bool {
    tokio::select! {
        result = revisions.changed() => result.is_ok(),
        () = tokio::time::sleep(fallback) => true,
    }
}

/// Auto-lock policy loop: evaluates idle-timeout and max-unlocked policies for
/// each provider every 30 seconds.
///
/// Reads autolock settings from live_config on every tick so config file changes
/// take effect without a restart.
async fn autolock_loop(
    state: Arc<rosec_secret_service::ServiceState>,
    ssh_manager: Option<Arc<ssh::SshManager>>,
    totp_manager: Option<Arc<totp::TotpManager>>,
) {
    let check_interval = tokio::time::Duration::from_secs(30);
    loop {
        tokio::time::sleep(check_interval).await;

        let mut any_locked = false;

        for provider in state.providers_ordered() {
            let provider_id = provider.id().to_string();
            let policy = state.effective_autolock_policy(&provider_id);

            // Check idle timeout (0 means disabled).
            if let Some(idle_min) = policy.idle_timeout_minutes
                && idle_min != 0
                && state.is_idle_expired(idle_min)
            {
                tracing::info!(
                    provider = %provider_id,
                    idle_minutes = idle_min,
                    "idle timeout expired, locking provider"
                );
                if let Err(e) = state.auto_lock_provider(&provider_id).await {
                    tracing::warn!(provider = %provider_id, "auto-lock failed: {e}");
                } else {
                    any_locked = true;
                }
                continue;
            }

            // Check max-unlocked timeout (0 means disabled).
            if let Some(max_min) = policy.max_unlocked_minutes
                && max_min != 0
                && state.is_provider_max_unlocked_expired(&provider_id, max_min)
            {
                tracing::info!(
                    provider = %provider_id,
                    max_minutes = max_min,
                    "max-unlocked timeout expired, locking provider"
                );
                if let Err(e) = state.auto_lock_provider(&provider_id).await {
                    tracing::warn!(provider = %provider_id, "auto-lock failed: {e}");
                } else {
                    any_locked = true;
                }
            }
        }

        if any_locked && state.all_providers_locked() {
            if let Some(ref sm) = ssh_manager {
                sm.clear();
            }
            if let Some(ref tm) = totp_manager {
                tm.clear();
            }
            state.mark_locked();
        }
    }
}

/// Log a background task failure with progressive suppression.
///
/// Logs warnings for the first 3 failures, a suppression notice on the 4th,
/// and silently skips further warnings. Errors starting with `"locked::"` are
/// logged at debug level since they indicate an expected locked-provider state.
///
/// `provider_id = None` is used by the cross-provider safety-net rebuild,
/// which has no single provider to attribute to; the log line shows
/// `provider="(all providers)"` rather than an empty value.
fn log_background_failure(
    consecutive: &mut u32,
    provider_id: Option<&str>,
    operation: &str,
    error: &dyn std::fmt::Display,
) {
    let scope = provider_id.unwrap_or("(all providers)");
    let err_str = error.to_string();
    if err_str.starts_with("locked::") {
        tracing::debug!(provider = %scope, "background {operation} skipped — provider locked");
        return;
    }
    *consecutive += 1;
    let attempt = *consecutive;
    if attempt <= 3 {
        tracing::warn!(provider = %scope, attempt, "background {operation} failed: {error}");
    } else if attempt == 4 {
        tracing::warn!(
            provider = %scope,
            "background {operation} has failed {attempt} times, suppressing further warnings",
        );
    }
}

/// Query the D-Bus daemon for who currently owns `name`, returning a
/// human-readable string with the PID and process name if available.
async fn bus_name_owner_info(conn: &zbus::Connection, name: &str) -> String {
    // Ask the bus daemon for the unique name of the current owner.
    let proxy = match zbus::fdo::DBusProxy::new(conn).await {
        Ok(p) => p,
        Err(_) => return "  (could not query bus daemon)".to_string(),
    };

    let bus_name = match zbus::names::BusName::try_from(name) {
        Ok(n) => n,
        Err(_) => return format!("  (invalid bus name: {name})"),
    };
    let unique_name = match proxy.get_name_owner(bus_name).await {
        Ok(n) => n.to_string(),
        Err(_) => return "  (no current owner found — may have just exited)".to_string(),
    };

    let unique_bus_name = match zbus::names::BusName::try_from(unique_name.as_str()) {
        Ok(n) => n,
        Err(_) => return format!("  current owner: {unique_name} (invalid unique name)"),
    };
    let pid = match proxy.get_connection_unix_process_id(unique_bus_name).await {
        Ok(p) => p,
        Err(_) => return format!("  current owner: {unique_name} (PID unknown)"),
    };

    // Read process name from /proc/<pid>/comm (Linux only).
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    format!("  current owner: {comm} (PID {pid}, bus name {unique_name})")
}

/// Wait for ctrl-c (SIGINT) or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();

    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(e) => {
                tracing::warn!(
                    "failed to register SIGTERM handler: {e}, falling back to SIGINT only"
                );
                ctrl_c.await.ok();
            }
        }
    }

    #[cfg(not(unix))]
    {
        ctrl_c.await.ok();
    }
}
/// Ask logind for the session that owns our PID via `GetSessionByPID`.
///
/// Returns the session ID string (e.g. "3") on success, or `None` if logind
/// is unavailable or our process has no associated session (e.g. running in a
/// pure TTY without PAM, or inside a container).
async fn find_session_by_pid(system_bus: &zbus::Connection) -> Option<String> {
    let pid = std::process::id();
    let proxy = zbus::Proxy::new(
        system_bus,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await
    .ok()?;

    // GetSessionByPID returns the object path of the session, e.g.
    // /org/freedesktop/login1/session/_33  (where _33 is the encoded session ID)
    let session_path: zbus::OwnedObjectPath = proxy.call("GetSessionByPID", &(pid,)).await.ok()?;

    // The session ID is the last path component, with systemd D-Bus encoding
    // reversed (_XX → char).  For the common numeric case this is a no-op.
    let id_encoded = session_path.as_str().rsplit('/').next()?;
    let id = decode_dbus_path_component(id_encoded);
    tracing::debug!(pid, session_id = %id, "resolved session ID from logind");
    Some(id)
}

/// Find all graphical sessions (wayland or x11) for our UID via logind's
/// `ListSessions`.
///
/// Returns a vec of `(session_id, object_path)` for each graphical session
/// belonging to the current user.  Used to subscribe to Lock/Unlock signals
/// on all of them so providers are only locked when *every* graphical session
/// is locked.
async fn find_graphical_sessions(system_bus: &zbus::Connection) -> Vec<(String, String)> {
    // SAFETY: getuid() is always safe and has no preconditions.
    let uid = unsafe { libc::getuid() };
    let proxy = match zbus::Proxy::new(
        system_bus,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await
    {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };

    // ListSessions returns a(susso): (session_id, uid, user_name, seat, object_path)
    let sessions: Vec<(String, u32, String, String, zbus::OwnedObjectPath)> =
        match proxy.call("ListSessions", &()).await {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

    let mut result = Vec::new();
    for (id, sess_uid, _, _, obj_path) in &sessions {
        if *sess_uid != uid {
            continue;
        }
        let sess_proxy = match zbus::Proxy::new(
            system_bus,
            "org.freedesktop.login1",
            obj_path.as_str(),
            "org.freedesktop.login1.Session",
        )
        .await
        {
            Ok(p) => p,
            Err(_) => continue,
        };
        let sess_type: String = match sess_proxy.get_property("Type").await {
            Ok(t) => t,
            Err(_) => continue,
        };
        if sess_type == "wayland" || sess_type == "x11" {
            tracing::debug!(
                session_id = %id,
                session_type = %sess_type,
                "found graphical session"
            );
            result.push((id.clone(), obj_path.to_string()));
        }
    }

    if result.is_empty() {
        tracing::debug!("no graphical sessions found for uid {uid}");
    }
    result
}

/// Check whether a single logind session (by object path) is graphical
/// (wayland or x11) and belongs to our UID.
async fn is_graphical_session(system_bus: &zbus::Connection, obj_path: &str) -> bool {
    let uid = unsafe { libc::getuid() };
    let proxy = match zbus::Proxy::new(
        system_bus,
        "org.freedesktop.login1",
        obj_path,
        "org.freedesktop.login1.Session",
    )
    .await
    {
        Ok(p) => p,
        Err(_) => return false,
    };
    // The User property is (uid, object_path).  We only need the uid.
    let sess_uid: u32 = match proxy
        .get_property::<(u32, zbus::OwnedObjectPath)>("User")
        .await
    {
        Ok((u, _)) => u,
        Err(_) => return false,
    };
    if sess_uid != uid {
        return false;
    }
    let sess_type: String = match proxy.get_property("Type").await {
        Ok(t) => t,
        Err(_) => return false,
    };
    sess_type == "wayland" || sess_type == "x11"
}

/// Reverse systemd's D-Bus object-path encoding: `_XX` → the character with
/// hex code `XX`.  Alphanumeric characters and `_` that are not followed by
/// two hex digits are passed through unchanged.
fn decode_dbus_path_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '_' {
            // Try to consume exactly two hex digits.
            let h1 = chars.next();
            let h2 = chars.next();
            match (h1, h2) {
                (Some(a), Some(b)) if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => {
                    let byte = u8::from_str_radix(&format!("{a}{b}"), 16).unwrap_or(b'_');
                    out.push(byte as char);
                }
                (Some(a), Some(b)) => {
                    out.push('_');
                    out.push(a);
                    out.push(b);
                }
                (Some(a), None) => {
                    out.push('_');
                    out.push(a);
                }
                (None, _) => out.push('_'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Subscribe to logind D-Bus signals and enforce on_session_lock / on_logout policies.
///
/// Connects to the **system** bus where `org.freedesktop.login1` lives.
/// Always subscribes to all signals regardless of the current config values;
/// config flags are re-read from `state.live_config()` on each signal arrival
/// so hot-reloading `on_session_lock` or `on_logout` takes effect immediately.
///
/// Signals watched:
/// - `PrepareForSleep(true)` on `org.freedesktop.login1.Manager` → lock (always)
/// - `Lock` on `org.freedesktop.login1.Session` (our own session) → lock if on_session_lock
/// - `SessionRemoved` on `org.freedesktop.login1.Manager` → lock if on_logout
///
/// The function runs until an unrecoverable error occurs (e.g. system bus disconnected).
///
/// Each signal handler iterates providers and checks their effective autolock
/// policies before locking.
async fn logind_watcher(
    state: Arc<rosec_secret_service::ServiceState>,
    ssh_manager: Option<Arc<ssh::SshManager>>,
    totp_manager: Option<Arc<totp::TotpManager>>,
) -> anyhow::Result<()> {
    use futures_util::TryStreamExt;
    use zbus::Connection;

    let system_bus = Connection::system().await?;
    //
    // Find all graphical sessions (wayland/x11) for our UID.  We track their
    // lock state individually so providers are only locked when *every*
    // graphical session is locked.
    //
    // `session_locks` maps object_path → is_locked.
    use std::collections::HashMap;

    let graphical = find_graphical_sessions(&system_bus).await;
    let mut session_locks: HashMap<String, bool> = HashMap::new();
    for (id, obj_path) in &graphical {
        tracing::debug!(session_id = %id, path = %obj_path, "tracking graphical session");
        session_locks.insert(obj_path.clone(), false);
    }

    // Also resolve a "primary" session ID for the SessionRemoved (logout)
    // handler — prefer XDG_SESSION_ID, then GetSessionByPID, then the first
    // graphical session.
    let primary_session_id: Option<String> = match std::env::var("XDG_SESSION_ID").ok() {
        Some(id) => Some(id),
        None => match find_session_by_pid(&system_bus).await {
            Some(id) => Some(id),
            None => graphical.first().map(|(id, _)| id.clone()),
        },
    };
    // PrepareForSleep — fires before suspend/hibernate (always honoured).
    let sleep_rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.login1.Manager")
        .member("PrepareForSleep")
        .path("/org/freedesktop/login1")
        .build()?;
    let mut sleep_stream =
        zbus::MessageStream::for_match_rule(sleep_rule, &system_bus, None).await?;

    // SessionRemoved — fires when any session ends (on_logout policy).
    let session_removed_rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.login1.Manager")
        .member("SessionRemoved")
        .path("/org/freedesktop/login1")
        .build()?;
    let mut session_removed_stream =
        zbus::MessageStream::for_match_rule(session_removed_rule, &system_bus, None).await?;

    // SessionNew — fires when a session is created (dynamic tracking).
    let session_new_rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.login1.Manager")
        .member("SessionNew")
        .path("/org/freedesktop/login1")
        .build()?;
    let mut session_new_stream =
        zbus::MessageStream::for_match_rule(session_new_rule, &system_bus, None).await?;

    // Lock/Unlock — subscribe to ALL sessions (no path filter) and filter
    // against our tracked set in the handler.  This avoids managing a dynamic
    // number of per-session streams.
    let lock_rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.login1.Session")
        .member("Lock")
        .build()?;
    let mut lock_stream = zbus::MessageStream::for_match_rule(lock_rule, &system_bus, None).await?;

    let unlock_rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.login1.Session")
        .member("Unlock")
        .build()?;
    let mut unlock_stream =
        zbus::MessageStream::for_match_rule(unlock_rule, &system_bus, None).await?;

    if session_locks.is_empty() {
        tracing::warn!(
            "no graphical sessions found — session Lock/Unlock signals will not trigger auto-lock"
        );
    }

    tracing::info!(
        sessions = session_locks.len(),
        primary = primary_session_id.as_deref().unwrap_or("unknown"),
        "logind watcher started"
    );
    let all_sessions_locked =
        |locks: &HashMap<String, bool>| !locks.is_empty() && locks.values().all(|v| *v);
    loop {
        tokio::select! {
            msg = sleep_stream.try_next() => {
                match msg {
                    Ok(Some(msg)) => {
                        if let Ok(going_to_sleep) = msg.body().deserialize::<(bool,)>()
                            && going_to_sleep.0
                        {
                            tracing::info!("logind: PrepareForSleep — locking all providers");
                            if let Some(ref sm) = ssh_manager {
                                sm.clear();
                            }
                            if let Some(ref tm) = totp_manager {
                                tm.clear();
                            }
                            if let Err(e) = state.auto_lock().await {
                                tracing::warn!("auto-lock on sleep failed: {e}");
                            }
                        }
                    }
                    Ok(None) => {
                        anyhow::bail!("PrepareForSleep stream ended");
                    }
                    Err(e) => {
                        tracing::debug!("PrepareForSleep stream error (skipping): {e}");
                    }
                }
            }
            msg = session_removed_stream.try_next() => {
                match msg {
                    Ok(Some(msg)) => {
                        if let Ok(body) = msg.body().deserialize::<(String, zbus::OwnedObjectPath)>() {
                            let removed_id = &body.0;
                            let removed_path = body.1.to_string();

                            // Stop tracking this session if it was graphical.
                            if session_locks.remove(&removed_path).is_some() {
                                tracing::debug!(
                                    session_id = %removed_id,
                                    remaining = session_locks.len(),
                                    "graphical session removed from tracking"
                                );
                            }

                            // Apply on_logout policy if this was our primary session.
                            if primary_session_id.as_deref() == Some(removed_id.as_str()) {
                                let mut any_locked = false;
                                for provider in state.providers_ordered() {
                                    let pid = provider.id().to_string();
                                    let policy = state.effective_autolock_policy(&pid);
                                    if policy.on_logout {
                                        tracing::info!(
                                            session = %removed_id,
                                            provider = %pid,
                                            "logind: primary session removed — locking provider"
                                        );
                                        if let Err(e) = state.auto_lock_provider(&pid).await {
                                            tracing::warn!(provider = %pid, "auto-lock on logout failed: {e}");
                                        } else {
                                            any_locked = true;
                                        }
                                    }
                                }
                                if any_locked && state.all_providers_locked() {
                                    if let Some(ref sm) = ssh_manager {
                                        sm.clear();
                                    }
                                    if let Some(ref tm) = totp_manager {
                                        tm.clear();
                                    }
                                    state.mark_locked();
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        anyhow::bail!("SessionRemoved stream ended");
                    }
                    Err(e) => {
                        tracing::debug!("SessionRemoved stream error (skipping): {e}");
                    }
                }
            }
            msg = session_new_stream.try_next() => {
                match msg {
                    Ok(Some(msg)) => {
                        // SessionNew(id: &str, path: OwnedObjectPath)
                        if let Ok(body) = msg.body().deserialize::<(String, zbus::OwnedObjectPath)>() {
                            let new_id = &body.0;
                            let new_path = body.1.to_string();
                            if !session_locks.contains_key(&new_path)
                                && is_graphical_session(&system_bus, &new_path).await
                            {
                                tracing::info!(
                                    session_id = %new_id,
                                    path = %new_path,
                                    "new graphical session — adding to Lock tracking"
                                );
                                session_locks.insert(new_path, false);
                            }
                        }
                    }
                    Ok(None) => {
                        anyhow::bail!("SessionNew stream ended");
                    }
                    Err(e) => {
                        tracing::debug!("SessionNew stream error (skipping): {e}");
                    }
                }
            }
            msg = lock_stream.try_next() => {
                match msg {
                    Ok(Some(msg)) => {
                        let path = msg.header().path().map(|p| p.to_string()).unwrap_or_default();
                        if let Some(locked) = session_locks.get_mut(&path) {
                            *locked = true;
                            tracing::debug!(session = %path, "session locked");

                            // Only lock providers when ALL graphical sessions are locked.
                            if all_sessions_locked(&session_locks) {
                                let mut any_locked = false;
                                for provider in state.providers_ordered() {
                                    let pid = provider.id().to_string();
                                    let policy = state.effective_autolock_policy(&pid);
                                    if policy.on_session_lock {
                                        tracing::info!(
                                            provider = %pid,
                                            "logind: all graphical sessions locked — locking provider"
                                        );
                                        if let Err(e) = state.auto_lock_provider(&pid).await {
                                            tracing::warn!(provider = %pid, "auto-lock on session lock failed: {e}");
                                        } else {
                                            any_locked = true;
                                        }
                                    }
                                }
                                if any_locked && state.all_providers_locked() {
                                    if let Some(ref sm) = ssh_manager {
                                        sm.clear();
                                    }
                                    if let Some(ref tm) = totp_manager {
                                        tm.clear();
                                    }
                                    state.mark_locked();
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        anyhow::bail!("Lock stream ended");
                    }
                    Err(e) => {
                        tracing::debug!("Lock stream error (skipping): {e}");
                    }
                }
            }
            msg = unlock_stream.try_next() => {
                match msg {
                    Ok(Some(msg)) => {
                        let path = msg.header().path().map(|p| p.to_string()).unwrap_or_default();
                        if let Some(locked) = session_locks.get_mut(&path) {
                            *locked = false;
                            tracing::debug!(session = %path, "session unlocked");
                        }
                    }
                    Ok(None) => {
                        anyhow::bail!("Unlock stream ended");
                    }
                    Err(e) => {
                        tracing::debug!("Unlock stream error (skipping): {e}");
                    }
                }
            }
        }
    }
}

/// Register lifecycle and nudge event callbacks on every provider.
///
/// Remote nudge callbacks (sync / lock) are set as fields on
/// [`ProviderCallbacks`] before calling `set_event_callbacks()`.  Providers
/// that support remote push notifications (e.g. Bitwarden PM) wire these
/// into their internal SignalR handler.
///
/// Called once after `state` and `ssh_manager` are created, and again after
/// each hot-reload that adds a new provider.
fn wire_provider_callbacks(
    state: &Arc<rosec_secret_service::ServiceState>,
    ssh_manager: &Option<Arc<ssh::SshManager>>,
    totp_manager: &Option<Arc<totp::TotpManager>>,
    fido2_registry: &Option<Arc<fido2::Fido2Registry>>,
) {
    use rosec_core::ProviderCallbacks;

    for provider in state.providers_ordered() {
        let provider_id = provider.id().to_string();
        if let Some(sm) = ssh_manager {
            sm.register_provider(&provider);
        }
        if let Some(tm) = totp_manager {
            tm.register_provider(&provider);
        }
        if let Some(fr) = fido2_registry {
            fr.register_provider(&provider);
        }
        let unlocked_provider = Arc::downgrade(&provider);
        let locked_provider = Arc::downgrade(&provider);
        let synced_provider = Arc::downgrade(&provider);
        let providers_for_lock = Arc::clone(state);

        let ssh_unlocked = ssh_manager.clone();
        let ssh_locked = ssh_manager.clone();
        let totp_unlocked = totp_manager.clone();
        let totp_locked = totp_manager.clone();
        let fido2_unlocked = fido2_registry.clone();
        let fido2_locked = fido2_registry.clone();
        let providers_for_unlock = Arc::clone(state);
        let providers_for_sync = Arc::clone(state);
        let synced_id = provider_id.clone();
        let failed_id = provider_id.clone();

        let sync_state = Arc::clone(state);
        let lock_state = Arc::clone(state);
        let nudge_sync_id = provider_id.clone();
        let logout_source = rosec_secret_service::state::RemoteLogoutSource::new(&provider);

        let callbacks = ProviderCallbacks {
            on_unlocked: Some(Arc::new(move || {
                let Some(provider) = unlocked_provider.upgrade() else {
                    return;
                };
                if !providers_for_unlock
                    .provider_by_id(provider.id())
                    .is_some_and(|current| Arc::ptr_eq(&current, &provider))
                {
                    return;
                }
                if let Some(sm) = &ssh_unlocked {
                    sm.activate_provider(&provider);
                }
                if let Some(tm) = &totp_unlocked {
                    tm.activate_provider(&provider);
                }
                if let Some(fr) = &fido2_unlocked {
                    fr.activate_provider(&provider);
                }
                providers_for_unlock.events.set_locked_if(
                    Some(provider.id()),
                    false,
                    &[provider.id().to_owned()],
                    || {
                        providers_for_unlock
                            .provider_by_id(provider.id())
                            .is_some_and(|current| Arc::ptr_eq(&current, &provider))
                    },
                );
            })),
            on_locked: Some(Arc::new(move || {
                let Some(provider) = locked_provider.upgrade() else {
                    return;
                };
                if !providers_for_lock
                    .provider_by_id(provider.id())
                    .is_some_and(|current| Arc::ptr_eq(&current, &provider))
                {
                    return;
                }
                if let Some(ref sm) = ssh_locked {
                    sm.remove_provider_instance(&provider);
                }
                if let Some(ref tm) = totp_locked {
                    tm.remove_provider_instance(&provider);
                }
                if let Some(ref fr) = fido2_locked {
                    fr.remove_provider_instance(&provider);
                }
                providers_for_lock.events.set_locked_if(
                    Some(provider.id()),
                    true,
                    &[provider.id().to_owned()],
                    || {
                        providers_for_lock
                            .provider_by_id(provider.id())
                            .is_some_and(|current| Arc::ptr_eq(&current, &provider))
                    },
                );
            })),
            on_sync_succeeded: Some(Arc::new(move |changed| {
                let Some(provider) = synced_provider.upgrade() else {
                    return;
                };
                if !providers_for_sync
                    .provider_by_id(provider.id())
                    .is_some_and(|current| Arc::ptr_eq(&current, &provider))
                {
                    return;
                }
                if !changed {
                    return;
                }
                providers_for_sync
                    .events
                    .confirm_content_changed_if(&synced_id, || {
                        providers_for_sync
                            .provider_by_id(provider.id())
                            .is_some_and(|current| Arc::ptr_eq(&current, &provider))
                    });
            })),
            on_sync_failed: Some(Arc::new(move || {
                tracing::debug!(provider = %failed_id, "sync failed (SSH keys unchanged)");
            })),
            on_remote_sync_nudge: Some(Arc::new(move || {
                let s = Arc::clone(&sync_state);
                let id = nudge_sync_id.clone();
                tokio::spawn(async move {
                    match s.try_sync_provider(&id).await {
                        Ok(true) => tracing::debug!(provider = %id, "remote nudge: sync triggered"),
                        Ok(false) => {
                            tracing::debug!(provider = %id, "remote nudge: sync skipped (busy, locked, or retry delayed)")
                        }
                        Err(e) => {
                            tracing::debug!(provider = %id, error = %e, "remote nudge: sync trigger failed")
                        }
                    }
                });
            })),
            on_remote_lock_nudge: Some(Arc::new(move || {
                let s = Arc::clone(&lock_state);
                let source = logout_source.clone();
                tokio::spawn(async move {
                    if let Err(error) = s.auto_lock_after_remote_logout(&source).await {
                        tracing::warn!(%error, "remote nudge: auto-lock failed");
                    }
                });
            })),
        };

        if let Err(e) = provider.set_event_callbacks(callbacks) {
            tracing::warn!(provider = %provider.id(), error = %e, "failed to set event callbacks (lock poisoned)");
        }
    }
    state.events.wake();
}

struct ProviderLoader {
    blocked_cache_policies: HashSet<String>,
    registry: rosec_wasm::PluginRegistry,
    pending_enrollments: HashMap<String, rosec_wasm::enrollment::EnrollmentUnavailable>,
}

impl ProviderLoader {
    async fn build(
        &mut self,
        path: &std::path::Path,
        entry: &rosec_core::config::ProviderEntry,
    ) -> Result<Arc<dyn Provider>> {
        if self.blocked_cache_policies.contains(&entry.id) {
            return Ok(Arc::new(deferred_provider::DeferredProvider::new(entry)));
        }
        let result = build_single_provider(path, entry, &self.registry).await;
        self.pending_enrollments.remove(&entry.id);
        match result {
            Ok(provider) => Ok(provider),
            Err(error) => match error.downcast::<rosec_wasm::enrollment::EnrollmentUnavailable>() {
                Ok(pending) => {
                    tracing::warn!(provider = %entry.id, %pending, "provider enrollment unavailable; will retry");
                    self.pending_enrollments.insert(entry.id.clone(), pending);
                    Ok(Arc::new(deferred_provider::DeferredProvider::new(entry)))
                }
                Err(other) => Err(other),
            },
        }
    }
}

/// Build all configured providers, in order.
///
/// Local vaults (`kind = "local"`) and external providers (`kind = "bitwarden-pm"`,
/// `"bitwarden-sm"`, etc.) are built from the unified `[[provider]]` config entries.
/// Both go through the same `Provider` trait.
async fn build_providers(
    config_path: &std::path::Path,
    config: &Config,
    loader: &mut ProviderLoader,
) -> Result<Vec<Arc<dyn Provider>>> {
    if config.provider.is_empty() {
        tracing::warn!("no providers configured");
        return Ok(Vec::new());
    }

    if let Err(msg) = rosec_core::config::check_local_vault_path_conflicts(config) {
        anyhow::bail!("invalid provider config: {msg}");
    }

    let mut providers: Vec<Arc<dyn Provider>> = Vec::with_capacity(config.provider.len());

    for entry in &config.provider {
        if !entry.enabled {
            tracing::info!(
                provider_id = %entry.id,
                provider_kind = %entry.kind,
                "provider disabled, skipping"
            );
            continue;
        }
        match entry.kind.as_str() {
            "local" => {
                let provider = build_vault_provider(entry);
                tracing::info!(
                    vault_id = %entry.id,
                    path = %entry.path.as_deref().unwrap_or(""),
                    "vault initialized"
                );
                providers.push(provider);
            }
            _ => match loader.build(config_path, entry).await {
                Ok(provider) => {
                    tracing::info!(
                        provider_id = %entry.id,
                        provider_kind = %entry.kind,
                        "provider initialized"
                    );
                    providers.push(provider);
                }
                Err(e) if e.to_string().starts_with("unknown provider kind") => {
                    tracing::warn!(
                        provider_id = %entry.id,
                        provider_kind = %entry.kind,
                        "unknown provider type; skipping"
                    );
                }
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "failed to initialize provider '{}': {e}",
                        entry.id
                    ));
                }
            },
        }
    }

    Ok(providers)
}

/// Construct a vault provider from a `[[provider]]` config entry with `kind = "local"`.
///
/// The path undergoes `~` expansion and, if relative, is resolved against
/// `$XDG_DATA_HOME/rosec/vaults/`.
fn build_vault_provider(entry: &rosec_core::config::ProviderEntry) -> Arc<dyn Provider> {
    let path = rosec_core::config::resolve_vault_path(entry.path.as_deref().unwrap_or(""));
    Arc::new(rosec_vault::LocalVault::new(&entry.id, path))
}

/// Compute a stable fingerprint string for a provider config entry.
///
/// Compute a fingerprint for a provider entry by serializing it to JSON with
/// sorted map keys.  Two entries are considered identical iff their fingerprints
/// are equal, so hot-reload only removes/re-adds providers that materially
/// changed.
///
/// Using serde serialization ensures that every field (including newly added
/// ones) participates in the fingerprint automatically.  Map keys are sorted
/// to make the output deterministic regardless of `HashMap` iteration order.
fn provider_fingerprint(entry: &rosec_core::config::ProviderEntry) -> String {
    fn sort_json(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(map) => {
                let sorted: serde_json::Map<String, serde_json::Value> = map
                    .iter()
                    .map(|(k, v)| (k.clone(), sort_json(v)))
                    .collect::<std::collections::BTreeMap<_, _>>()
                    .into_iter()
                    .collect();
                serde_json::Value::Object(sorted)
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(sort_json).collect())
            }
            other => other.clone(),
        }
    }

    entry
        .effective_settings()
        .map(|v| sort_json(&v).to_string())
        .unwrap_or_else(|_| format!("{entry:?}"))
}

/// `(provider_id, fingerprint)` pairs for every provider in `cfg`, in
/// config order. Used by the hot-reload watcher to diff old vs new state.
fn fingerprint_providers(cfg: &rosec_core::config::Config) -> Vec<(String, String)> {
    cfg.provider
        .iter()
        .map(|entry| (entry.id.clone(), provider_fingerprint(entry)))
        .collect()
}

/// Watch the config file and hot-reload providers when it changes.
///
/// Uses `notify` (inotify on Linux) to detect writes/renames, debounces
/// rapid events with a 500 ms quiet period, then diffs the provider list:
/// - New provider IDs → construct and hot-add
/// - Removed provider IDs → lock then hot-remove
/// - Changed options for an existing ID → treat as remove + add
///
/// `initial_config` is the config that was active when the daemon started (or
/// last reloaded).  It is used to seed the fingerprint so the first comparison
/// is against actual config values rather than bare provider IDs.
///
/// Parse errors are logged as warnings; the running config is left intact.
async fn config_watcher(
    state: Arc<rosec_secret_service::ServiceState>,
    config_path: PathBuf,
    initial_config: Config,
    ssh_manager: Option<Arc<ssh::SshManager>>,
    totp_manager: Option<Arc<totp::TotpManager>>,
    fido2_registry: Option<Arc<fido2::Fido2Registry>>,
    mut loader: ProviderLoader,
) -> anyhow::Result<()> {
    use tokio::sync::mpsc;

    let (tx, mut rx) = mpsc::channel::<()>(1);

    // notify's callback is sync; we send a unit through the channel to wake
    // the async side.  The channel capacity of 1 naturally coalesces bursts.
    let mut watcher = notify::RecommendedWatcher::new(
        move |res: notify::Result<notify::Event>| {
            match res {
                Ok(event) => {
                    use notify::EventKind::*;
                    // React to writes, renames-to (atomic saves), and removes.
                    if matches!(event.kind, Modify(_) | Create(_) | Remove(_)) {
                        let _ = tx.try_send(());
                    }
                }
                Err(e) => tracing::warn!("config watcher notify error: {e}"),
            }
        },
        notify::Config::default(),
    )?;

    // Watch the parent directory so we catch atomic rename-based saves
    // (common with editors like vim/neovim and tools like toml_edit's write).
    let watch_dir = config_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("config path has no parent directory"))?;

    // Ensure the config directory exists so the watcher can be set up even
    // when rosecd starts before any config file has been written (e.g. on
    // first run before `rosec provider add` has been called).
    std::fs::create_dir_all(watch_dir).map_err(|e| {
        anyhow::anyhow!(
            "cannot create config directory {}: {e}",
            watch_dir.display()
        )
    })?;

    let mut watched_dirs = std::collections::BTreeSet::new();
    update_config_watches(&mut watcher, &mut watched_dirs, &config_path)?;
    tracing::info!(path = %config_path.display(), "config watcher started");

    // Seed `known` from the initial config fingerprints so the first diff
    // compares actual config values — not bare provider IDs.
    let mut known: Vec<(String, String)> = fingerprint_providers(&initial_config);
    let mut known_config = serde_json::to_value(&initial_config)?;

    let mut retry_cleanup = true;
    loop {
        if retry_cleanup
            || !loader.pending_enrollments.is_empty()
            || !loader.blocked_cache_policies.is_empty()
        {
            tokio::select! {
                event = rx.recv() => if event.is_none() { break; },
                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
        } else if rx.recv().await.is_none() {
            break;
        }
        retry_cleanup = false;

        // Debounce: drain any additional events that arrive within 500 ms.
        while let Ok(Some(())) =
            tokio::time::timeout(tokio::time::Duration::from_millis(500), rx.recv()).await
        {}

        // An atomic replacement may briefly remove the root config. Keep the
        // running configuration until its replacement is available.
        if !config_path.exists()
            && let Err(error) = rosec_core::config_edit::recover_detach(&config_path)
        {
            tracing::warn!(%error, "could not recover interrupted config edit");
            retry_cleanup = true;
            continue;
        }
        if !config_path.exists() {
            tracing::debug!("config file removed, skipping reload");
            continue;
        }

        let _reload = state.config_reload.lock().await;
        let mut new_config = match load_config(&config_path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(
                    path = %config_path.display(),
                    error = %e,
                    "config hot-reload: parse error — keeping current config"
                );
                continue;
            }
        };

        if let Err(error) = update_config_watches(&mut watcher, &mut watched_dirs, &config_path) {
            tracing::warn!(%error, "could not update config fragment watches");
        }
        if new_config.service.wasm_trusted_key != initial_config.service.wasm_trusted_key
            || new_config.service.wasm_verify != initial_config.service.wasm_verify
            || new_config.service.wasm_prefer != initial_config.service.wasm_prefer
        {
            tracing::warn!(
                "WASM trust or discovery settings changed; restart rosecd to apply them. Keeping the running configuration."
            );
            continue;
        }

        // Same treatment as a parse error: an invalid provider set never
        // reaches reconcile_providers, so the running config stays intact.
        if let Err(msg) = rosec_core::config::check_local_vault_path_conflicts(&new_config) {
            tracing::warn!(
                path = %config_path.display(),
                error = %msg,
                "config hot-reload: invalid provider config — keeping current config"
            );
            continue;
        }

        // Use one registry for revocation and for attaching the new providers.
        if new_config.provider.iter().any(|entry| {
            entry.kind != "local"
                && !loader.registry.contains_kind(&entry.kind)
                && (loader.blocked_cache_policies.contains(&entry.id)
                    || !entry.offline_cache_enabled()
                    || !known
                        .iter()
                        .any(|(id, fp)| id == &entry.id && fp == &provider_fingerprint(entry)))
        }) {
            tracing::info!("hot-reload: re-scanning WASM plugins for missing provider kinds");
            loader.registry = rosec_wasm::discovery::scan_plugins(
                new_config.service.wasm_prefer,
                new_config.service.wasm_verify,
                &new_config.service.wasm_trusted_key,
            );
        }
        let policy_for = |kind: &str| loader.registry.get(kind).map(|p| &p.policy);
        let blocked = match rosec_wasm::enrollment::prepare_daemon_cache_policy(
            &config_path,
            &new_config,
            &policy_for,
            Some((&state.live_config(), &loader.blocked_cache_policies)),
        ) {
            Ok(blocked) => blocked,
            Err(error) => {
                tracing::warn!(%error, "will retry offline cache policy before reloading configuration");
                retry_cleanup = true;
                continue;
            }
        };
        let was_blocked = std::mem::replace(&mut loader.blocked_cache_policies, blocked);
        if let Err(error) = rosec_wasm::enrollment::reconcile_with_policies(
            &config_path,
            &mut new_config,
            &policy_for,
        ) {
            tracing::warn!(%error, "will retry provider enrollment cleanup");
            retry_cleanup = true;
        }
        // Build fingerprints for the new config.
        let new_fingerprints = fingerprint_providers(&new_config);

        let config_value = serde_json::to_value(&new_config)?;
        // Changed entries are constructed with their new account information below.
        loader.pending_enrollments.retain(|id, _| {
            new_fingerprints
                .iter()
                .any(|new| &new.0 == id && known.contains(new))
        });
        let stale_enrollments: HashSet<&str> = new_config
            .provider
            .iter()
            .filter(|entry| entry.enabled)
            .filter_map(|entry| {
                if was_blocked.contains(&entry.id)
                    != loader.blocked_cache_policies.contains(&entry.id)
                {
                    return Some(entry.id.as_str());
                }
                if let Some(pending) = loader.pending_enrollments.get(&entry.id) {
                    return pending
                        .ready_to_retry(&config_path, entry)
                        .then_some(entry.id.as_str());
                }
                if retry_cleanup {
                    return None;
                }
                let provider = state.provider_by_id(&entry.id)?;
                matches!(
                    provider.login_password_slot(),
                    Err(rosec_core::ProviderError::Locked)
                )
                .then_some(entry.id.as_str())
            })
            .collect();
        if config_value == known_config && new_fingerprints == known && stale_enrollments.is_empty()
        {
            tracing::debug!("config unchanged, no reload needed");
            continue;
        }

        tracing::info!(path = %config_path.display(), "config changed, hot-reloading providers");

        reconcile_providers(
            &config_path,
            &state,
            &known,
            &new_fingerprints,
            &stale_enrollments,
            &new_config,
            &ssh_manager,
            &totp_manager,
            &fido2_registry,
            &mut loader,
        )
        .await;

        if let Err(error) = state.reload_collections(&new_config).await {
            tracing::warn!(%error, "could not reload Secret Service collections; keeping the current collection layout");
            known = new_fingerprints;
            continue;
        }

        log_non_provider_section_changes(&state, &new_config).await;

        state.update_live_config(new_config.clone());
        known = new_fingerprints;
        known_config = config_value;
        tracing::info!(
            "hot-reload complete ({} providers active)",
            state.provider_count()
        );
    }

    Ok(())
}

/// Watch lexical and resolved parents so Home Manager link switches and
/// atomic saves of included files both trigger a reload.
fn update_config_watches(
    watcher: &mut notify::RecommendedWatcher,
    watched: &mut std::collections::BTreeSet<PathBuf>,
    config_path: &std::path::Path,
) -> anyhow::Result<()> {
    let desired = rosec_core::config_load::load(config_path)?.watch_dirs;
    for path in desired.difference(watched) {
        watcher.watch(path, notify::RecursiveMode::NonRecursive)?;
    }
    for path in watched.difference(&desired) {
        watcher.unwatch(path)?;
    }
    *watched = desired;
    Ok(())
}

/// Apply a new fingerprint set to `ServiceState`: remove gone/changed providers,
/// then add new or changed providers using the registry selected during reload.
#[allow(clippy::too_many_arguments)]
async fn reconcile_providers(
    config_path: &std::path::Path,
    state: &Arc<rosec_secret_service::ServiceState>,
    known: &[(String, String)],
    new_fingerprints: &[(String, String)],
    stale_enrollments: &HashSet<&str>,
    new_config: &Config,
    ssh_manager: &Option<Arc<ssh::SshManager>>,
    totp_manager: &Option<Arc<totp::TotpManager>>,
    fido2_registry: &Option<Arc<fido2::Fido2Registry>>,
    loader: &mut ProviderLoader,
) {
    let known_ids: HashSet<&str> = known.iter().map(|(id, _)| id.as_str()).collect();
    let known_map: std::collections::HashMap<&str, &str> = known
        .iter()
        .map(|(id, fp)| (id.as_str(), fp.as_str()))
        .collect();
    let new_map: std::collections::HashMap<&str, &str> = new_fingerprints
        .iter()
        .map(|(id, fp)| (id.as_str(), fp.as_str()))
        .collect();

    for id in &known_ids {
        let changed = stale_enrollments.contains(id)
            || new_map
                .get(id)
                .is_none_or(|new_fp| known_map.get(id) != Some(new_fp));
        if !changed {
            continue;
        }
        // Revoke derived material before awaiting the old instance's lock.
        if let Some(sm) = ssh_manager {
            sm.remove_provider(id);
        }
        if let Some(tm) = totp_manager {
            tm.remove_provider(id);
        }
        if let Some(fr) = fido2_registry {
            fr.remove_provider(id);
        }
        if state.hotreload_remove_provider(id).await {
            tracing::info!(provider_id = id, "hot-reload: removed provider");
            if let Some(sm) = ssh_manager {
                sm.remove_provider(id);
            }
        }
    }

    let mut added_any = false;
    for entry in &new_config.provider {
        let id = entry.id.as_str();
        let is_new = !known_ids.contains(id);
        let is_changed = known_map
            .get(id)
            .is_some_and(|old_fp| new_map.get(id).is_some_and(|new_fp| old_fp != new_fp));
        if !(is_new || is_changed || stale_enrollments.contains(id)) {
            continue;
        }
        if !entry.enabled {
            tracing::info!(provider_id = id, "hot-reload: provider disabled, skipping");
            continue;
        }
        let added = match entry.kind.as_str() {
            "local" => {
                let provider = build_vault_provider(entry);
                state.hotreload_add_provider(provider);
                tracing::info!(vault_id = id, "hot-reload: added vault");
                true
            }
            _ => match loader.build(config_path, entry).await {
                Ok(provider) => {
                    state.hotreload_add_provider(provider);
                    tracing::info!(provider_id = id, "hot-reload: added provider");
                    true
                }
                Err(e) => {
                    tracing::warn!(provider_id = id, error = %e, "hot-reload: failed to construct provider");
                    false
                }
            },
        };
        added_any |= added;
    }

    if added_any {
        wire_provider_callbacks(state, ssh_manager, totp_manager, fido2_registry);
    }
}

/// Apply non-provider config-section changes (dedup, ordering, autolock,
/// prompt, refresh interval, per-provider sync fraction) and log each one.
/// Rebuilds the cache if dedup or ordering changed.
async fn log_non_provider_section_changes(
    state: &Arc<rosec_secret_service::ServiceState>,
    new_config: &Config,
) {
    let old_config = state.live_config();
    let mut dedup_changed = false;

    if new_config.service.dedup_strategy != old_config.service.dedup_strategy
        || new_config.service.dedup_time_fallback != old_config.service.dedup_time_fallback
    {
        state
            .router
            .update_config(rosec_core::router::RouterConfig {
                dedup_strategy: new_config.service.dedup_strategy,
                dedup_time_fallback: new_config.service.dedup_time_fallback,
            });
        tracing::info!(
            dedup_strategy = ?new_config.service.dedup_strategy,
            dedup_time_fallback = ?new_config.service.dedup_time_fallback,
            "hot-reload: service dedup config updated"
        );
        dedup_changed = true;
    }

    let config_order: Vec<String> = new_config
        .provider
        .iter()
        .filter(|e| e.enabled)
        .map(|e| e.id.clone())
        .collect();
    if state.reorder_providers(&config_order) {
        tracing::info!("hot-reload: provider order updated");
        dedup_changed = true;
    }

    if dedup_changed {
        tracing::info!("hot-reload: rebuilding cache for new dedup/ordering config");
        let state2 = Arc::clone(state);
        if let Err(e) = state2.refresh_cache().await {
            tracing::warn!(error = %e, "hot-reload: cache rebuild failed after dedup config change");
        }
    }

    if new_config.service.refresh_interval_secs != old_config.service.refresh_interval_secs {
        tracing::info!(
            refresh_interval_secs = ?new_config.service.refresh_interval_secs,
            "hot-reload: refresh_interval_secs updated (takes effect on next timer tick)"
        );
    }

    for new_entry in &new_config.provider {
        let old_fraction = old_config
            .provider
            .iter()
            .find(|e| e.id == new_entry.id)
            .and_then(|e| e.cache_sync_modifier);
        if new_entry.cache_sync_modifier != old_fraction {
            tracing::info!(
                provider = %new_entry.id,
                cache_sync_modifier = ?new_entry.cache_sync_modifier,
                effective = new_entry.effective_cache_sync_modifier(),
                "hot-reload: cache_sync_modifier updated (takes effect on next sync tick)"
            );
        }
    }

    if new_config.autolock != old_config.autolock {
        tracing::info!(
            idle_timeout_minutes = ?new_config.autolock.idle_timeout_minutes,
            max_unlocked_minutes = ?new_config.autolock.max_unlocked_minutes,
            on_session_lock = new_config.autolock.on_session_lock,
            on_logout = new_config.autolock.on_logout,
            "hot-reload: autolock policy updated"
        );
    }

    if new_config.prompt.backend != old_config.prompt.backend
        || new_config.prompt.args != old_config.prompt.args
    {
        tracing::info!(
            backend = %new_config.prompt.backend,
            "hot-reload: prompt config updated"
        );
    }
}

/// Construct a single provider from a config entry.
///
/// Extracted from `build_providers` so the hot-reload watcher can reuse it
/// without re-parsing the whole config.
///
/// All providers are returned locked; the daemon unlocks them via `AuthProvider`
/// D-Bus calls once the user supplies credentials interactively.
async fn build_single_provider(
    config_path: &std::path::Path,
    entry: &rosec_core::config::ProviderEntry,
    plugin_registry: &rosec_wasm::PluginRegistry,
) -> anyhow::Result<Arc<dyn Provider>> {
    match entry.kind.as_str() {
        kind if plugin_registry.contains_kind(kind) => {
            let discovered = plugin_registry.get(kind).expect("contains_kind was true");

            let name = entry
                .options
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&entry.id)
                .to_string();

            let policy = &discovered.policy;
            let mut guest_options = policy
                .options_for_provider(entry, || Ok(Some(load_or_create_device_id())))
                .with_context(|| format!("policy defaults for provider '{}'", entry.id))?;
            policy.report_unknown_options(&entry.id, &guest_options);
            let resolved = policy
                .resolve(&guest_options)
                .map_err(|e| anyhow::anyhow!("policy resolve for provider '{}': {e}", entry.id))?;

            policy.use_guest_paths(&mut guest_options);

            let effective = rosec_wasm::policy::effective_allowed_hosts(
                policy,
                entry.allowed_hosts.as_deref(),
                &entry.additional_hosts,
                &entry.options,
            );
            if effective.replaced {
                tracing::warn!(
                    provider = %entry.id,
                    kind = %kind,
                    count = entry.allowed_hosts.as_ref().map_or(0, Vec::len),
                    "user config replaced policy network.allowed_hosts via allowed_hosts"
                );
            }
            if !effective.added.is_empty() {
                tracing::info!(
                    provider = %entry.id,
                    kind = %kind,
                    added = ?effective.added,
                    "extending allowed_hosts with user additional_hosts"
                );
            }
            let allowed_hosts = effective.hosts;

            let wasm_config = rosec_wasm::WasmProviderConfig {
                id: entry.id.clone(),
                name,
                kind: kind.to_string(),
                wasm_path: discovered.wasm_path.display().to_string(),
                wasm_bytes: discovered.wasm_bytes.clone(),
                allowed_hosts,
                wasm_memory_limit_mib: entry
                    .wasm_memory_limit_mib
                    .unwrap_or(policy.wasm_memory_limit_mib),
                allowed_paths: resolved.allowed_paths,
                allowed_files: resolved.allowed_files,
                options: guest_options,
                offline_cache: entry.offline_cache_enabled(),
                cache: entry.cache,
                tls_mode: entry.tls_mode.clone(),
                tls_mode_probe: entry
                    .tls_mode_probe
                    .clone()
                    .unwrap_or_else(|| entry.tls_mode.clone()),
                unlock_timeout_secs: entry.unlock_timeout_secs,
            };

            Ok(Arc::new(
                rosec_wasm::WasmProvider::new_for_config(wasm_config, config_path, entry)
                    .map_err(|error| match error {
                        rosec_core::ProviderError::Other(cause) => cause,
                        other => other.into(),
                    })
                    .with_context(|| format!("plugin provider '{}'", entry.id))?,
            ))
        }
        other => anyhow::bail!("unknown provider kind '{other}'"),
    }
}

/// Extract the hostname from a URL string.  Returns `None` for malformed input.
/// Parse `--config <path>` from CLI args, falling back to XDG default.
fn parse_config_path() -> PathBuf {
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--config" || args[i] == "-c" {
            if let Some(path) = args.get(i + 1) {
                return PathBuf::from(path);
            }
            eprintln!("error: --config requires a path argument");
            std::process::exit(1);
        }
        if let Some(path) = args[i].strip_prefix("--config=") {
            return PathBuf::from(path);
        }
        if args[i] == "--version" || args[i] == "-V" {
            eprintln!(
                "rosecd {} ({})",
                env!("ROSEC_VERSION"),
                env!("ROSEC_GIT_SHA")
            );
            std::process::exit(0);
        }
        if args[i] == "--help" || args[i] == "-h" {
            eprintln!("Usage: rosecd [OPTIONS]");
            eprintln!();
            eprintln!("Options:");
            eprintln!(
                "  -c, --config <path>          Config file (default: $XDG_CONFIG_HOME/rosec/config.toml)"
            );
            #[cfg(feature = "private-socket")]
            {
                eprintln!(
                    "      --socket <path>          Run on a private bus at <path> (no session bus)"
                );
                eprintln!(
                    "      --no-migrate             Stay on private bus, never migrate to session bus"
                );
                eprintln!(
                    "      --migrate-interval <s>   Session bus poll interval in seconds (default: 1)"
                );
            }
            eprintln!("  -V, --version                Show version");
            eprintln!("  -h, --help                   Show this help message");
            std::process::exit(0);
        }
        i += 1;
    }
    default_config_path()
}

#[cfg(feature = "private-socket")]
fn parse_bus_config() -> bus::BusConfig {
    let args: Vec<String> = std::env::args().collect();
    let mut config = bus::BusConfig::default();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--socket" {
            i += 1;
            config.socket_path = Some(
                args.get(i)
                    .unwrap_or_else(|| {
                        eprintln!("error: --socket requires a path argument");
                        std::process::exit(1);
                    })
                    .into(),
            );
            config.no_migrate = true;
        } else if let Some(path) = args[i].strip_prefix("--socket=") {
            config.socket_path = Some(path.into());
            config.no_migrate = true;
        } else if args[i] == "--no-migrate" {
            config.no_migrate = true;
        } else if args[i] == "--migrate-interval" {
            i += 1;
            let secs: f64 = args.get(i).and_then(|s| s.parse().ok()).unwrap_or_else(|| {
                eprintln!("error: --migrate-interval requires a numeric value");
                std::process::exit(1);
            });
            config.migrate_interval = std::time::Duration::from_secs_f64(secs);
        } else if let Some(val) = args[i].strip_prefix("--migrate-interval=") {
            let secs: f64 = val.parse().unwrap_or_else(|_| {
                eprintln!("error: --migrate-interval requires a numeric value");
                std::process::exit(1);
            });
            config.migrate_interval = std::time::Duration::from_secs_f64(secs);
        }
        i += 1;
    }
    config
}

fn default_config_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| {
            tracing::warn!(
                "neither XDG_CONFIG_HOME nor HOME are set; using current directory for config"
            );
            PathBuf::from(".")
        });
    base.join("rosec").join("config.toml")
}

fn load_config(path: &PathBuf) -> Result<Config> {
    rosec_core::config_edit::recover_detach(path)?;
    if !path.exists() {
        tracing::warn!(
            "config file not found at {}, using defaults",
            path.display()
        );
        return Ok(Config::default());
    }

    // Warn if the config file is world- or group-readable — it may contain
    // sensitive options (access tokens, etc.) and should be 0600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match std::fs::metadata(path) {
            Ok(meta) => {
                let mode = meta.mode();
                // Bits for group-read (040), group-write (020), other-read (004), other-write (002)
                if mode & 0o077 != 0 {
                    tracing::warn!(
                        path = %path.display(),
                        mode = format!("{:o}", mode & 0o777),
                        "config file is readable by group or others — recommend: chmod 600 {}",
                        path.display()
                    );
                }
            }
            Err(e) => {
                tracing::warn!("could not check config file permissions: {e}");
            }
        }
    }

    Ok(rosec_core::config_load::load(path)?.config)
}
//
// Bitwarden APIs require a stable `deviceIdentifier`.  The WASM provider
// cannot access the filesystem, so the host injects the device ID
// into its init options.

/// Return `$XDG_DATA_HOME/rosec/device_id` (default
/// `~/.local/share/rosec/device_id`).
fn device_id_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
    Some(base.join("rosec").join("device_id"))
}

/// Load an existing device ID or create and persist a new one.
///
/// Falls back to an ephemeral UUID when the data directory is
/// inaccessible.
fn load_or_create_device_id() -> String {
    let Some(path) = device_id_path() else {
        tracing::warn!("cannot determine data directory; using ephemeral device ID");
        return uuid::Uuid::new_v4().to_string();
    };

    // Try reading an existing device ID.
    if let Ok(contents) = std::fs::read_to_string(&path) {
        let id = contents.trim().to_string();
        if !id.is_empty() {
            tracing::debug!("loaded persistent device ID from {}", path.display());
            return id;
        }
    }

    // Generate and persist a new one.
    let id = uuid::Uuid::new_v4().to_string();
    if let Some(parent) = path.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        tracing::warn!(error = %e, "failed to create data directory; using ephemeral device ID");
        return id;
    }

    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        match std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| f.write_all(id.as_bytes()))
        {
            Ok(()) => tracing::debug!("persisted new device ID to {}", path.display()),
            Err(e) => {
                tracing::warn!(error = %e, "failed to persist device ID to {}", path.display())
            }
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(e) = std::fs::write(&path, &id) {
            tracing::warn!(error = %e, "failed to persist device ID to {}", path.display());
        } else {
            tracing::debug!("persisted new device ID to {}", path.display());
        }
    }
    id
}

#[cfg(test)]
mod tests {
    use rosec_wasm::policy::extract_host_from_url;

    #[tokio::test(start_paused = true)]
    async fn inventory_refresh_waits_for_change_or_sixty_second_fallback() {
        let (tx, mut rx) = tokio::sync::watch::channel(0u64);
        let start = tokio::time::Instant::now();
        {
            let wait =
                super::wait_for_inventory_refresh(&mut rx, super::INVENTORY_RECONCILE_INTERVAL);
            tokio::pin!(wait);
            tokio::select! {
                _ = &mut wait => panic!("unchanged inventory refreshed on the old five-second cadence"),
                () = tokio::time::sleep(std::time::Duration::from_secs(59)) => {}
            }
            assert!(wait.await);
            assert_eq!(start.elapsed(), std::time::Duration::from_secs(60));
        }
        tx.send_replace(1);
        let start = tokio::time::Instant::now();
        assert!(
            super::wait_for_inventory_refresh(&mut rx, super::INVENTORY_RECONCILE_INTERVAL).await
        );
        assert!(start.elapsed().is_zero());
        // A change arriving during a refresh remains pending, even if watch coalesces it.
        tx.send_replace(2);
        tx.send_replace(3);
        assert!(
            super::wait_for_inventory_refresh(&mut rx, super::INVENTORY_RECONCILE_INTERVAL).await
        );
        assert_eq!(*rx.borrow(), 3);
        drop(tx);
        assert!(
            !super::wait_for_inventory_refresh(&mut rx, super::INVENTORY_RECONCILE_INTERVAL).await
        );
    }

    #[test]
    fn extract_host_from_base_url() {
        assert_eq!(
            extract_host_from_url("https://vault.example.com/identity"),
            Some("vault.example.com".into()),
        );
    }

    #[test]
    fn extract_host_with_port_strips_port() {
        assert_eq!(
            extract_host_from_url("https://vault.lan:8443/api"),
            Some("vault.lan".into()),
        );
    }

    #[test]
    fn extract_host_garbage_returns_none() {
        assert_eq!(extract_host_from_url("not-a-url"), None);
    }
    #[test]
    fn fragment_atomic_replacement_notifies_daemon() {
        use notify::Watcher;
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("config.toml");
        let parts = dir.path().join("parts");
        std::fs::create_dir(&parts).unwrap();
        std::fs::write(&main, "include = ['parts/settings.toml']").unwrap();
        let fragment = parts.join("settings.toml");
        std::fs::write(&fragment, "[service]\nssh_fuse = false").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = notify::RecommendedWatcher::new(
            move |event: notify::Result<notify::Event>| {
                if let Ok(event) = event {
                    let _ = tx.send(event);
                }
            },
            notify::Config::default(),
        )
        .unwrap();
        let mut watched = std::collections::BTreeSet::new();
        super::update_config_watches(&mut watcher, &mut watched, &main).unwrap();
        assert!(watched.contains(&parts));
        let replacement = parts.join("replacement");
        std::fs::write(&replacement, "[service]\nssh_fuse = true").unwrap();
        std::fs::rename(replacement, &fragment).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let event = rx
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .unwrap();
            if event.paths.contains(&fragment) {
                break;
            }
        }
        assert!(super::load_config(&main).unwrap().service.ssh_fuse);
    }
}

#[cfg(test)]
mod consumer_wiring_tests {
    use super::*;
    #[tokio::test]
    async fn callbacks_publish_confirmed_results_and_revoke_without_waiting_for_worker() {
        let provider = Arc::new(fido2::tests::DelayedProvider {
            locked: false.into(),
            callbacks: Default::default(),
            entered: Default::default(),
            release: Default::default(),
        });
        let source: Arc<dyn Provider> = provider.clone();
        let state = Arc::new(rosec_secret_service::ServiceState::new(
            vec![source.clone()],
            Arc::new(rosec_core::router::Router::new(
                rosec_core::router::RouterConfig {
                    dedup_strategy: rosec_core::DedupStrategy::Newest,
                    dedup_time_fallback: rosec_core::DedupTimeFallback::Created,
                },
            )),
            Arc::new(rosec_secret_service::session::SessionManager::new()),
            zbus::Connection::session().await.unwrap(),
            tokio::runtime::Handle::current(),
        ));
        let registry = Arc::new(fido2::Fido2Registry::new());
        wire_provider_callbacks(&state, &None, &None, &Some(registry.clone()));
        let sync = provider
            .callbacks
            .lock()
            .unwrap()
            .on_sync_succeeded
            .clone()
            .unwrap();
        let before = state.change_snapshot().0;
        sync(false);
        assert_eq!(state.change_snapshot().0, before);
        sync(true);
        assert!(state.change_snapshot().0 > before);
        let task = {
            let state = state.clone();
            let registry = registry.clone();
            tokio::spawn(async move {
                registry.rebuild(&state.fido2_providers()).await;
            })
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            provider.entered.notified(),
        )
        .await
        .unwrap();
        source.lock().await.unwrap();
        assert!(registry.find("example.com", &[]).is_empty());
        provider.release.notify_one();
        task.await.unwrap();
        assert!(registry.find("example.com", &[]).is_empty());
        state.hotreload_remove_provider("local").await;
        let before = state.change_snapshot().0;
        sync(true); // A retired provider callback cannot publish new state.
        assert_eq!(state.change_snapshot().0, before);
    }
}
