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
use rosec_fuse::{MountHandle, SshFuseEntry};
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
    // Drop after the mount so a new daemon cannot race the old unmount.
    _ownership: Option<Arc<AgentLock>>,
}

impl std::fmt::Debug for SshManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshManager")
            .field("agent_sock", &self.agent_sock)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct AgentLock(std::fs::File);

impl Drop for AgentLock {
    fn drop(&mut self) {
        // A concurrent fork can temporarily retain the open file description
        // until exec. Release explicitly so the next startup can claim it now.
        if let Err(error) = self.0.unlock() {
            warn!(%error, "failed to release SSH agent lock");
        }
    }
}

/// D-Bus name ownership is per bus, but several buses can share a runtime
/// directory. Serialize stale socket recovery and keep the lock for the
/// listener lifetime. Never unlink the lock file, even after shutdown.
async fn claim_agent_socket(path: &std::path::Path) -> std::io::Result<AgentLock> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};

    let lock = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path.with_extension("sock.lock"))?;
    lock.try_lock()?;
    let lock = AgentLock(lock);

    // Older daemons do not hold the lock. Only a refused connection to
    // the same socket is evidence that it is safe to recover the path.
    let original = match path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_socket() => meta,
        Ok(_) => return Err(Error::new(ErrorKind::AlreadyExists, "not a socket")),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(lock),
        Err(e) => return Err(e),
    };
    match tokio::time::timeout(
        Duration::from_secs(1),
        tokio::net::UnixStream::connect(path),
    )
    .await?
    {
        Ok(_) => return Err(ErrorKind::AddrInUse.into()),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {}
        Err(e) => return Err(e),
    }
    let current = path.symlink_metadata()?;
    if (original.dev(), original.ino()) != (current.dev(), current.ino()) {
        return Err(ErrorKind::AddrInUse.into());
    }
    std::fs::remove_file(path)?;
    Ok(lock)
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

        let ownership = match claim_agent_socket(&agent_sock).await {
            Ok(lock) => Arc::new(lock),
            Err(error) => {
                warn!(path = %agent_sock.display(), %error, "cannot claim SSH agent socket, disabling SSH agent and FUSE");
                return None;
            }
        };

        let store = KeyStore::new();

        {
            let agent =
                SshAgent::new(Arc::clone(&store), agent_sock.clone()).with_confirm(confirm_cb);
            let serve = match agent.bind() {
                Ok(serve) => serve,
                Err(error) => {
                    warn!(%error, "SSH agent bind failed, disabling SSH agent and FUSE");
                    return None;
                }
            };
            let listener_lock = Arc::clone(&ownership);
            tokio::spawn(async move {
                let _ownership = listener_lock;
                if let Err(e) = serve.await {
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
            _ownership: Some(ownership),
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
                Ok(mut guard) => guard.replace_snapshot(new_entries),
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
        let fuse = Arc::clone(&handle.fuse);
        drop(state);

        // Never hold the mount or key-store lock during snapshot construction.
        let snap_entries: Vec<_> = match self.store.read() {
            Ok(guard) => guard.iter().map(SshFuseEntry::from).collect(),
            Err(e) => {
                warn!("SSH key store lock poisoned in refresh_fuse: {e}");
                return;
            }
        };
        fuse.update_public(&snap_entries);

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

/// Build a [`ConfirmCallback`] that spawns `rosec-prompt` in confirmation mode.
///
/// `get_config` is called at prompt time (not at construction) so it picks up
/// hot-reloaded prompt config changes.
///
/// Fails closed when ssh_confirm=true but no GUI/TTY is available to ask
/// for confirmation — the whole point of ssh_confirm is to defeat silent
/// abuse, so a headless fallback that signs anyway makes the option a no-op.
pub fn build_confirm_callback(
    get_config: impl Fn() -> (
        PromptConfig,
        rosec_core::config::SandboxConfig,
        zbus::Connection,
    ) + Send
    + Sync
    + 'static,
) -> ConfirmCallback {
    Arc::new(move |fingerprint: String, item_name: String| {
        let (cfg, sandbox_cfg, conn) = get_config();
        Box::pin(async move {
            let Some(prompt) =
                crate::prompt::DaemonPrompt::from_config(&cfg, sandbox_cfg, Some(conn))
            else {
                warn!("rosec-prompt not found alongside daemon binary, denying sign request");
                return false;
            };
            confirm_sign(&prompt, &fingerprint, &item_name).await
        })
    })
}

pub(super) async fn confirm_sign(
    prompt: &crate::prompt::DaemonPrompt,
    fingerprint: &str,
    item_name: &str,
) -> bool {
    let request_json = serde_json::json!({
        "title": "SSH sign request",
        "message": format!("Allow key \u{201c}{item_name}\u{201d} ({fingerprint}) to sign?"),
        "hint": "",
        "provider": "",
        "confirm_label": "Allow",
        "cancel_label": "Deny",
        "fields": [],
        "confirm_mode": true,
    });
    prompt.confirm_request(request_json).await
}

#[cfg(test)]
mod socket_tests {
    use super::claim_agent_socket;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[tokio::test]
    async fn concurrent_startup_cannot_claim_socket_before_bind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let owner = claim_agent_socket(&path).await.unwrap();
        assert!(claim_agent_socket(&path).await.is_err());
        drop(owner);
        claim_agent_socket(&path).await.unwrap();
    }

    #[tokio::test]
    async fn preserve_live_legacy_listener() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let _listener = UnixListener::bind(&path).unwrap();
        assert_eq!(
            claim_agent_socket(&path).await.unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        UnixStream::connect(&path).unwrap();
    }

    #[tokio::test]
    async fn recover_stale_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        // Bind without listening so even a concurrently forked process
        // cannot keep a listener alive through an inherited descriptor.
        tokio::net::UnixSocket::new_stream()
            .unwrap()
            .bind(&path)
            .unwrap();
        let _owner = claim_agent_socket(&path).await.unwrap();
        UnixListener::bind(&path).unwrap();
    }

    #[test]
    #[ignore = "requires host /dev/fuse and fusermount3"]
    fn mounted_fuse_preserves_agent_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let mount = rosec_fuse::mount(&dir.path().join("mount"), path.clone()).unwrap();
        let _replacement = UnixListener::bind(&path).unwrap();
        drop(mount);
        UnixStream::connect(&path).unwrap();
    }

    #[tokio::test]
    async fn preserve_unexpected_files_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        std::fs::write(&path, "keep").unwrap();
        assert!(claim_agent_socket(&path).await.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep");
        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(claim_agent_socket(&link).await.is_err());
        assert!(link.is_symlink());
    }
}

#[cfg(test)]
mod revocation_tests {
    use super::*;
    use crate::fido2::tests::DelayedProvider;
    fn unmounted_manager() -> SshManager {
        SshManager {
            gate: Default::default(),
            store: KeyStore::new(),
            fuse: Mutex::new(MountState {
                handle: None,
                last_attempt: Some(Instant::now()),
            }),
            ssh_dir: PathBuf::new(),
            agent_sock: PathBuf::new(),
            _ownership: None,
        }
    }

    #[test]
    fn unmounted_refresh_skips_the_key_store() {
        let manager = unmounted_manager();
        let (done, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let store = manager.store.write().unwrap();
            scope.spawn(|| {
                manager.refresh_fuse();
                done.send(()).unwrap();
            });
            // Bound the wait so a regression cannot deadlock the test.
            let result = rx.recv_timeout(Duration::from_secs(5));
            drop(store);
            result.expect("unmounted refresh waited on the key store");
        });
    }

    #[tokio::test]
    async fn revoked_material_cannot_be_restored_by_pending_rebuild() {
        let manager = Arc::new(unmounted_manager());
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
            _ownership: None,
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
            _ownership: None,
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
