//! SSH agent and FUSE filesystem manager for `rosecd`.
//!
//! [`SshManager`] owns the [`KeyStore`], the background SSH agent listener, and
//! the FUSE mount handle.  It is the single point of contact between the
//! `rosecd` main loop and the `rosec-ssh-agent` / `rosec-fuse` crates.
//!
//! ## Lifecycle
//!
//! 1. [`SshManager::start`] — allocates paths, starts the agent socket listener,
//!    mounts the FUSE filesystem, returns the manager handle.
//! 2. [`SshManager::rebuild`] — called after each sync / unlock event; fetches
//!    all SSH keys from all provided providers, repopulates the key store, and
//!    refreshes the FUSE snapshot.
//! 3. [`SshManager::remove_provider`] — called when a provider is locked or
//!    removed; evicts that provider's keys from the store and refreshes FUSE.
//! 4. [`SshManager::clear`] — evicts all keys (called on global lock / shutdown).
//! 5. Drop of [`SshManager`] unmounts the FUSE filesystem and closes the agent
//!    socket (both handled by their respective RAII wrappers).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use rosec_core::config::PromptConfig;
use rosec_core::{Capability, Provider};
use rosec_fuse::MountHandle;
use rosec_ssh_agent::ConfirmCallback;
use rosec_ssh_agent::keystore::{KeyStore, build_entry};
use rosec_ssh_agent::session::SshAgent;
use ssh_key::PrivateKey;
use tracing::{debug, info, warn};

/// Throttle for FUSE re-mount retries, so a permanently-unmountable
/// environment (e.g. forced `NoNewPrivileges`) isn't hammered on every event.
const MOUNT_RETRY_COOLDOWN: Duration = Duration::from_secs(10);

struct MountState {
    handle: Option<MountHandle>,
    last_attempt: Option<Instant>,
}

/// Manages the SSH agent and FUSE filesystem on behalf of `rosecd`.
pub struct SshManager {
    gate: rosec_events::ConsumerGate,
    store: Arc<RwLock<KeyStore>>,
    /// Lazily-mounted FUSE export; the agent serves keys from `store`, so it
    /// still works while this is unmounted.
    fuse: Mutex<MountState>,
    ssh_dir: PathBuf,
    agent_sock: PathBuf,
}

impl std::fmt::Debug for SshManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshManager")
            .field("agent_sock", &self.agent_sock)
            .finish_non_exhaustive()
    }
}

impl SshManager {
    pub fn register_provider(&self, provider: &Arc<dyn Provider>) {
        self.gate.register(provider);
    }
    pub fn activate_provider(&self, provider: &Arc<dyn Provider>) {
        self.gate.activate(provider);
    }

    /// Start the SSH agent and FUSE filesystem.
    ///
    /// The agent socket is placed at `$XDG_RUNTIME_DIR/rosec/agent.sock`;
    /// the FUSE mount at `$XDG_RUNTIME_DIR/rosec/ssh/`.
    ///
    /// `confirm_cb` is called before signing with keys that have
    /// `require_confirm = true` (from `custom.ssh_confirm` / `custom.ssh-confirm`).
    ///
    /// Returns `None` and logs a warning if `XDG_RUNTIME_DIR` is unset or the
    /// FUSE mount / socket creation fails — the daemon continues without SSH
    /// agent support rather than aborting.
    pub async fn start(confirm_cb: ConfirmCallback) -> Option<Self> {
        let runtime_dir = match std::env::var("XDG_RUNTIME_DIR") {
            Ok(d) => PathBuf::from(d),
            Err(_) => {
                warn!("XDG_RUNTIME_DIR not set — SSH agent and FUSE filesystem disabled");
                return None;
            }
        };

        let rosec_dir = runtime_dir.join("rosec");
        let ssh_dir = rosec_dir.join("ssh");
        // Agent socket lives OUTSIDE the FUSE mountpoint (one level up) so it
        // can be bound on the real filesystem, not through FUSE.
        let agent_sock = rosec_dir.join("agent.sock");

        // Create the runtime dir so the agent socket can bind even when the
        // FUSE mount is unavailable (the mount is retried lazily).
        if let Err(e) = std::fs::create_dir_all(&rosec_dir) {
            warn!(
                path = %rosec_dir.display(),
                "failed to create runtime dir (SSH agent disabled): {e}"
            );
            return None;
        }

        // Remove stale socket from a previous run.
        if agent_sock.exists()
            && let Err(e) = std::fs::remove_file(&agent_sock)
        {
            warn!(path = %agent_sock.display(), "failed to remove stale agent socket: {e}");
        }

        let store = KeyStore::new();

        {
            let agent =
                SshAgent::new(Arc::clone(&store), agent_sock.clone()).with_confirm(confirm_cb);
            tokio::spawn(async move {
                if let Err(e) = agent.listen().await {
                    warn!("SSH agent listener exited: {e}");
                }
            });
        }

        info!(sock = %agent_sock.display(), "SSH agent ready");

        Some(Self {
            gate: Default::default(),
            store,
            fuse: Mutex::new(MountState {
                handle: None,
                last_attempt: None,
            }),
            ssh_dir,
            agent_sock,
        })
    }

    /// Mount the FUSE filesystem if not already mounted, retrying a failed
    /// boot-time mount (throttled by [`MOUNT_RETRY_COOLDOWN`]) so an early-boot
    /// failure self-heals on the next unlock.
    fn ensure_mounted(&self) {
        let mut state = match self.fuse.lock() {
            Ok(g) => g,
            Err(e) => {
                warn!("SSH FUSE mount lock poisoned: {e}");
                return;
            }
        };
        if state.handle.is_some() {
            return;
        }
        if let Some(last) = state.last_attempt
            && last.elapsed() < MOUNT_RETRY_COOLDOWN
        {
            return;
        }
        state.last_attempt = Some(Instant::now());
        match rosec_fuse::mount(&self.ssh_dir, self.agent_sock.clone()) {
            Ok(h) => {
                info!(mount = %self.ssh_dir.display(), "SSH FUSE ready");
                state.handle = Some(h);
            }
            Err(e) => {
                // Expected under NoNewPrivileges and early boot; the agent
                // still serves keys from the store.
                warn!("SSH FUSE mount failed (will retry on next unlock): {e:#}");
            }
        }
    }

    /// Rebuild the key store from the given set of providers.
    ///
    /// For each provider that is unlocked:
    /// 1. Call `list_ssh_keys()` to discover available keys.
    /// 2. Call `get_ssh_private_key(item_id)` for each key.
    /// 3. Parse the PEM and build a [`KeyEntry`].
    ///
    /// Keys from providers that are locked or that return errors are skipped
    /// with a debug log.  After all providers are processed the FUSE snapshot
    /// is refreshed atomically.
    pub async fn rebuild(&self, providers: &[Arc<dyn Provider>]) -> bool {
        let (epoch, providers) = self.gate.begin(providers);
        self.ensure_mounted();

        let mut new_entries = Vec::new();
        let mut complete = true;

        for provider in &providers {
            // Only providers declaring Ssh contribute keys — matches the
            // TOTP/Sync rebuild loops and makes the declared capability
            // authoritative. Result-equivalent today: every provider that
            // exports `list_ssh_keys` also declares Ssh, and vice versa.
            if !provider.capabilities().contains(&Capability::Ssh) {
                continue;
            }

            let provider_id = provider.id().to_string();

            // Skip locked providers — no keys are available while locked.
            let locked = match provider.status().await {
                Ok(s) => s.locked,
                Err(e) => {
                    debug!(provider = %provider_id, error = %e, "ssh rebuild: status check failed, skipping");
                    complete = false;
                    continue;
                }
            };
            if locked {
                debug!(provider = %provider_id, "ssh rebuild: provider locked, skipping");
                continue;
            }

            let metas = match provider.list_ssh_keys().await {
                Ok(m) => m,
                Err(e) => {
                    debug!(provider = %provider_id, error = %e, "ssh rebuild: list_ssh_keys failed");
                    complete = false;
                    continue;
                }
            };

            debug!(provider = %provider_id, count = metas.len(), "ssh rebuild: discovered keys");

            for meta in metas {
                let material = match provider.get_ssh_private_key(&meta.item_id).await {
                    Ok(m) => m,
                    Err(e) => {
                        debug!(
                            provider = %provider_id,
                            item_id = %meta.item_id,
                            error = %e,
                            "ssh rebuild: get_ssh_private_key failed, skipping"
                        );
                        complete = false;
                        continue;
                    }
                };

                let private_key = match PrivateKey::from_openssh(material.pem.as_bytes()) {
                    Ok(k) => k,
                    Err(e) => {
                        debug!(
                            provider = %provider_id,
                            item = %meta.item_name,
                            error = %e,
                            "ssh rebuild: PEM parse failed, skipping"
                        );
                        continue;
                    }
                };

                let revision_date = meta.revision_date;

                match build_entry(
                    private_key,
                    meta.item_id.clone(),
                    meta.item_name.clone(),
                    provider_id.clone(),
                    meta.ssh_hosts.clone(),
                    meta.signing_principals.clone(),
                    meta.ssh_user.clone(),
                    meta.require_confirm,
                    revision_date,
                ) {
                    Some(entry) => {
                        debug!(
                            fingerprint = %entry.fingerprint,
                            item = %meta.item_name,
                            "ssh rebuild: loaded key"
                        );
                        new_entries.push(entry);
                    }
                    None => {
                        warn!(
                            provider = %provider_id,
                            item = %meta.item_name,
                            "ssh rebuild: failed to build key entry (serialisation error)"
                        );
                    }
                }
            }
        }

        self.gate.publish(epoch, || {
            match self.store.write() {
                Ok(mut guard) => {
                    guard.clear();
                    for entry in new_entries {
                        guard.insert(entry);
                    }
                }
                Err(e) => {
                    warn!("SSH key store lock poisoned during rebuild: {e}");
                    return;
                }
            }
            self.refresh_fuse();
        }) && complete
    }

    /// Revoke pending work before removing this provider's cached key material.
    pub fn remove_provider(&self, provider_id: &str) {
        self.gate
            .revoke(Some(provider_id), || self.evict_provider(provider_id));
    }
    pub fn remove_provider_instance(&self, provider: &Arc<dyn Provider>) {
        self.gate
            .revoke_source(provider, || self.evict_provider(provider.id()));
    }
    fn evict_provider(&self, provider_id: &str) {
        match self.store.write() {
            Ok(mut guard) => guard.remove_provider(provider_id),
            Err(e) => {
                warn!("SSH key store lock poisoned during eviction: {e}");
                return;
            }
        }
        self.refresh_fuse();
    }

    /// Clear all keys from the store and refresh FUSE.
    ///
    /// Called on global auto-lock.
    pub fn clear(&self) {
        self.gate.revoke(None, || {
            match self.store.write() {
                Ok(mut guard) => guard.clear(),
                Err(e) => {
                    warn!("SSH key store lock poisoned in clear: {e}");
                    return;
                }
            }
            info!("SSH key store cleared");
            self.refresh_fuse();
        });
    }

    /// Rebuild the FUSE snapshot from the current store contents.  No-op while
    /// the filesystem is unmounted.
    fn refresh_fuse(&self) {
        let snap_entries: Vec<rosec_ssh_agent::KeyEntry> = match self.store.read() {
            Ok(guard) => guard.iter().cloned().collect(),
            Err(e) => {
                warn!("SSH key store lock poisoned in refresh_fuse: {e}");
                return;
            }
        };

        let state = match self.fuse.lock() {
            Ok(g) => g,
            Err(e) => {
                warn!("SSH FUSE mount lock poisoned in refresh_fuse: {e}");
                return;
            }
        };
        let Some(handle) = state.handle.as_ref() else {
            return;
        };
        let refs: Vec<&rosec_ssh_agent::KeyEntry> = snap_entries.iter().collect();
        handle.fuse.update(&refs);

        // Compute a stable "last modified" time for logging.
        let newest = snap_entries
            .iter()
            .filter_map(|e| e.revision_date)
            .max()
            .unwrap_or(UNIX_EPOCH);
        let age_secs = SystemTime::now()
            .duration_since(newest)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        debug!(
            keys = snap_entries.len(),
            newest_age_secs = age_secs,
            "FUSE snapshot refreshed"
        );
    }
}

use std::time::SystemTime;

/// Find the `rosec-prompt` binary next to the current executable.
///
/// Returns `None` if no sibling exists. The daemon must not fall back to
/// a `$PATH` lookup — `$PATH` is attacker-influenceable in some launch
/// contexts (sysadmin-set environment, broken systemd unit, etc.) and a
/// silent fallback would let an attacker substitute their own `rosec-prompt`.
fn resolve_prompt_binary() -> Option<String> {
    rosec_core::prompt::resolve_sibling_binary("rosec-prompt")
        .map(|p| p.to_string_lossy().into_owned())
}

/// Resolve the prompt binary for a config: the sibling `rosec-prompt` for the
/// builtin backend, or the configured custom command. Shared with the FIDO2
/// gesture path.
pub fn resolve_prompt_binary_for(cfg: &PromptConfig) -> Option<String> {
    match cfg.backend.as_str() {
        "builtin" | "" => resolve_prompt_binary(),
        custom => Some(custom.to_string()),
    }
}

/// Build a [`ConfirmCallback`] that spawns `rosec-prompt` in confirmation mode.
///
/// `get_config` is called at prompt time (not at construction) so it picks up
/// hot-reloaded prompt config changes.
///
/// Fails closed when ssh_confirm=true but no GUI/TTY is available to ask
/// for confirmation — the whole point of ssh_confirm is to defeat silent
/// abuse, so a headless fallback that signs anyway makes the option a no-op.
pub fn build_confirm_callback(
    get_config: impl Fn() -> (PromptConfig, rosec_core::config::SandboxConfig) + Send + Sync + 'static,
) -> ConfirmCallback {
    Arc::new(move |fingerprint: String, item_name: String| {
        let (cfg, sandbox_cfg) = get_config();
        Box::pin(async move {
            // Resolve prompt binary and theme from the live config.
            let program = match cfg.backend.as_str() {
                "builtin" | "" => match resolve_prompt_binary() {
                    Some(p) => p,
                    None => {
                        warn!(
                            fingerprint = %fingerprint,
                            item = %item_name,
                            "rosec-prompt not found alongside daemon binary; \
                             denying sign request — refusing PATH fallback as \
                             a defence against $PATH-controlled substitution"
                        );
                        return false;
                    }
                },
                custom => custom.to_string(),
            };
            let theme_json = serde_json::to_value(&cfg.theme).unwrap_or_default();

            let has_display = std::env::var_os("WAYLAND_DISPLAY").is_some()
                || std::env::var_os("DISPLAY").is_some();
            let has_tty = std::path::Path::new("/dev/tty").exists();

            if !has_display && !has_tty {
                warn!(
                    fingerprint = %fingerprint,
                    item = %item_name,
                    "no display or TTY available for sign confirmation, denying"
                );
                return false;
            }

            let request_json = serde_json::json!({
                "title": "SSH sign request",
                "message": format!("Allow key \u{201c}{item_name}\u{201d} ({fingerprint}) to sign?"),
                "hint": "",
                "provider": "",
                "confirm_label": "Allow",
                "cancel_label": "Deny",
                "fields": [],
                "confirm_mode": true,
                "theme": theme_json,
            });

            let builtin_prompt = matches!(cfg.backend.as_str(), "builtin" | "");
            let mut response_channel = if builtin_prompt {
                match rosec_core::prompt::response_socket_pair() {
                    Ok(channel) => Some(channel),
                    Err(e) => {
                        warn!(error = %e, "private prompt response channel failed, denying sign");
                        return false;
                    }
                }
            } else {
                None
            };
            let mut cmd = tokio::process::Command::new(&program);
            if let Some((_, child_response)) = &response_channel {
                use std::os::fd::AsRawFd as _;
                rosec_core::prompt::attach_response_fd(
                    cmd.as_std_mut(),
                    child_response.as_raw_fd(),
                );
            }
            // SAFETY: pre_exec runs after fork() in the child process.
            // setsid() is async-signal-safe and has no preconditions.
            unsafe {
                cmd.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
            cmd.stdin(std::process::Stdio::piped())
                .stdout(if builtin_prompt {
                    std::process::Stdio::null()
                } else {
                    std::process::Stdio::piped()
                })
                .stderr(std::process::Stdio::inherit())
                .kill_on_drop(true);

            // Propagate sandbox decisions to the prompt subprocess so
            // its per-binary Landlock matches the operator's config.
            for (k, v) in rosec_core::sandbox::spawn::sandbox_env_for_subprocess(&sandbox_cfg) {
                cmd.env(k, v);
            }

            if !has_display {
                cmd.arg("--tty");
            }

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    warn!(
                        program = %program,
                        error = %e,
                        "failed to spawn rosec-prompt for sign confirmation, denying"
                    );
                    return false;
                }
            };
            let _response_reader = response_channel.take().map(|(reader, child_response)| {
                drop(child_response);
                reader
            });

            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt as _;
                if let Err(e) = stdin.write_all(request_json.to_string().as_bytes()).await {
                    warn!("rosec-prompt stdin write error: {e}, denying sign");
                    let _ = child.kill().await;
                    return false;
                }
                // stdin dropped here → EOF sent to child
            }

            // Bound the wait so a hung prompt cannot pin the SSH agent
            // forever. 120 s is well past any human interaction window.
            const CONFIRM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
            match tokio::time::timeout(CONFIRM_TIMEOUT, child.wait()).await {
                Ok(Ok(status)) => {
                    if status.success() {
                        true
                    } else {
                        info!(
                            fingerprint = %fingerprint,
                            item = %item_name,
                            "sign confirmation denied (prompt cancelled)"
                        );
                        false
                    }
                }
                Ok(Err(e)) => {
                    warn!("rosec-prompt wait error: {e}, denying sign");
                    false
                }
                Err(_) => {
                    warn!(
                        fingerprint = %fingerprint,
                        item = %item_name,
                        "rosec-prompt did not exit within {CONFIRM_TIMEOUT:?}, denying sign"
                    );
                    let _ = child.kill().await;
                    false
                }
            }
        })
    })
}

#[cfg(test)]
mod revocation_tests {
    use super::*;
    use crate::fido2::tests::DelayedProvider;
    #[tokio::test]
    async fn revoked_material_cannot_be_restored_by_pending_rebuild() {
        let manager = Arc::new(SshManager {
            gate: Default::default(),
            store: KeyStore::new(),
            fuse: Mutex::new(MountState {
                handle: None,
                last_attempt: Some(Instant::now()),
            }),
            ssh_dir: PathBuf::new(),
            agent_sock: PathBuf::new(),
        });
        let provider = Arc::new(DelayedProvider {
            locked: false.into(),
            callbacks: Default::default(),
            entered: Default::default(),
            release: Default::default(),
        });
        let source: Arc<dyn Provider> = provider.clone();
        manager.register_provider(&source);
        let task = {
            let manager = manager.clone();
            let source = source.clone();
            tokio::spawn(async move {
                manager.rebuild(&[source]).await;
            })
        };
        provider.entered.notified().await;
        manager.remove_provider("local");
        provider.release.notify_one();
        task.await.unwrap();
        assert!(manager.store.read().unwrap().is_empty());
        // Successful fresh unlock still loads the same data.
        manager.activate_provider(&source);
        provider.release.notify_one();
        manager.rebuild(&[source]).await;
        assert!(!(manager.store.read().unwrap().is_empty()));
        manager.clear();
        assert!(manager.store.read().unwrap().is_empty());
    }
    /// Opt-in host test: creates and unmounts only its own temporary filesystem.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires host /dev/fuse and fusermount3"]
    async fn mounted_fuse_revocation_survives_pending_rebuild() {
        use std::io::{Read, Seek};
        let temp = tempfile::tempdir().unwrap();
        let mountpoint = temp.path().join("mount");
        let manager = Arc::new(SshManager {
            gate: Default::default(),
            store: KeyStore::new(),
            fuse: Mutex::new(MountState {
                handle: Some(
                    rosec_fuse::mount(&mountpoint, temp.path().join("agent.sock")).unwrap(),
                ),
                last_attempt: None,
            }),
            ssh_dir: mountpoint.clone(),
            agent_sock: temp.path().join("agent.sock"),
        });
        let provider = Arc::new(DelayedProvider {
            locked: false.into(),
            callbacks: Default::default(),
            entered: Default::default(),
            release: Default::default(),
        });
        let source: Arc<dyn Provider> = provider.clone();
        manager.register_provider(&source);
        provider.release.notify_one();
        assert!(manager.rebuild(std::slice::from_ref(&source)).await);
        let file = std::fs::read_dir(mountpoint.join("keys/by-name"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let data = std::fs::read(&file).unwrap();
        assert!(data.starts_with(b"ssh-ed25519 "));
        assert!(std::fs::write(&file, b"forbidden").is_err());
        let mut held = std::fs::File::open(&file).unwrap();
        provider.entered.notified().await; // consume the initial rebuild notification
        let task = {
            let manager = manager.clone();
            let source = source.clone();
            tokio::spawn(async move { manager.rebuild(&[source]).await })
        };
        tokio::time::timeout(Duration::from_secs(2), provider.entered.notified())
            .await
            .unwrap();
        manager.remove_provider_instance(&source);
        assert!(std::fs::read(&file).is_err());
        held.rewind().unwrap();
        assert!(held.read_to_end(&mut Vec::new()).is_err());
        provider.release.notify_one();
        assert!(!task.await.unwrap());
        assert!(std::fs::read(&file).is_err());
        manager.activate_provider(&source);
        provider.release.notify_one();
        assert!(manager.rebuild(&[source]).await);
        assert!(std::fs::read(&file).is_ok());
        manager.clear();
        assert!(std::fs::read(&file).is_err());
        drop(held);
        drop(manager); // unmount before deleting the temporary directory
    }
}

#[cfg(test)]
mod keepassxc_tests {
    use super::*;
    use std::{fs, path::Path, process::Stdio};

    use rosec_core::{UnlockInput, config::TlsMode};
    use rosec_wasm::{WasmProvider, WasmProviderConfig};
    use serde_json::json;
    use tokio::{net::UnixStream, process::Command, time::timeout};
    use zeroize::Zeroizing;

    fn agent_command(program: &str, socket: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env("SSH_AUTH_SOCK", socket)
            .env_remove("SSH_AGENT_PID")
            .env("SSH_ASKPASS_REQUIRE", "never")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    #[tokio::test]
    #[ignore = "requires the KeePassXC WASM guest, synthetic fixture and OpenSSH tools"]
    async fn keepassxc_encrypted_ssh_roundtrip() {
        let fixture = PathBuf::from(
            std::env::var_os("ROSEC_KEEPASSXC_SSH_FIXTURE").expect("SSH fixture directory"),
        );
        let wasm = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../rosec-keepassxc-file/target/wasm32-wasip1/release/rosec_keepassxc_file.wasm");
        let database = fixture.join("ssh.kdbx").canonicalize().unwrap();
        let provider: Arc<dyn Provider> = Arc::new(
            WasmProvider::new(WasmProviderConfig {
                id: "keepassxc-ssh-fixture".into(),
                name: "KeePassXC SSH fixture".into(),
                kind: "keepassxc-file".into(),
                wasm_path: wasm.display().to_string(),
                wasm_bytes: Arc::new(fs::read(wasm).unwrap()),
                allowed_hosts: vec![],
                wasm_memory_limit_mib: Default::default(),
                allowed_paths: vec![],
                allowed_files: vec![database.clone()],
                options: [("path".into(), json!(database))].into(),
                offline_cache: false,
                cache: Default::default(),
                tls_mode: TlsMode::Bundled,
                tls_mode_probe: TlsMode::Bundled,
                unlock_timeout_secs: 30,
            })
            .unwrap(),
        );
        provider
            .unlock(UnlockInput::Password(Zeroizing::new(
                "test-password".into(),
            )))
            .await
            .unwrap();

        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("agent.sock");
        let manager = SshManager {
            gate: Default::default(),
            store: KeyStore::new(),
            fuse: Mutex::new(MountState {
                handle: None,
                last_attempt: Some(Instant::now()),
            }),
            ssh_dir: temp.path().join("ssh"),
            agent_sock: socket.clone(),
        };
        manager.register_provider(&provider);
        assert_eq!(provider.list_ssh_keys().await.unwrap().len(), 2);
        // A partial rebuild publishes the usable key even when decryption fails for another entry.
        assert!(!manager.rebuild(std::slice::from_ref(&provider)).await);

        let listener =
            tokio::spawn(SshAgent::new(Arc::clone(&manager.store), socket.clone()).listen());
        timeout(Duration::from_secs(5), async {
            while UnixStream::connect(&socket).await.is_err() {
                assert!(
                    !listener.is_finished(),
                    "SSH agent listener exited before binding"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("SSH agent socket ready");

        let public = fixture.join("matching.pub");
        let rejected = fixture.join("mismatched.pub");
        let expected = fs::read_to_string(&public).unwrap();
        let listing = agent_command("ssh-add", &socket)
            .arg("-L")
            .output()
            .await
            .unwrap();
        assert!(
            listing.status.success(),
            "{}",
            String::from_utf8_lossy(&listing.stderr)
        );
        let listed = String::from_utf8(listing.stdout).unwrap();
        assert_eq!(listed.lines().count(), 1);
        assert_eq!(
            listed.split_whitespace().take(2).collect::<Vec<_>>(),
            expected.split_whitespace().take(2).collect::<Vec<_>>()
        );

        let message = temp.path().join("message");
        fs::write(&message, b"rosec KeePassXC SSH round trip").unwrap();
        let sign = |key: &Path| {
            let mut command = agent_command("ssh-keygen", &socket);
            command
                .args(["-Y", "sign", "-n", "rosec", "-f"])
                .arg(key)
                .arg(&message);
            command
        };
        assert!(!sign(&rejected).output().await.unwrap().status.success());
        let signed = sign(&public).output().await.unwrap();
        assert!(
            signed.status.success(),
            "{}",
            String::from_utf8_lossy(&signed.stderr)
        );

        let allowed = temp.path().join("allowed_signers");
        fs::write(&allowed, format!("fixture {}", expected.trim_end())).unwrap();
        let verified = agent_command("ssh-keygen", &socket)
            .args(["-Y", "verify", "-n", "rosec", "-I", "fixture", "-f"])
            .arg(allowed)
            .arg("-s")
            .arg(message.with_extension("sig"))
            .stdin(Stdio::from(fs::File::open(message).unwrap()))
            .output()
            .await
            .unwrap();
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stderr)
        );

        listener.abort();
    }
}
