//! KeePassXC `.kdbx` file provider as an Extism WASM guest plugin for rosec.
//!
//! Reads a single user-configured `.kdbx` file via the `host_file` host
//! imports.  The master passphrase (and optional key file) are passed in
//! through `unlock()`; we decrypt the database in memory and serve items
//! through the standard rosec WASM provider protocol.
//!
//! # Status
//!
//! **EXPERIMENTAL.** Marked via `PluginManifest.experimental = true`.
//! Read-only: unlock decrypts via `keepass-rs`, but the plugin never writes
//! back to the .kdbx file. Supports sync, SSH keys, passkeys, and TOTP.
//!
//! # Configuration
//!
//! ```toml
//! [[provider]]
//! kind = "keepassxc-file"
//! id   = "kp-personal"
//! path = "/home/alice/Passwords.kdbx"
//! # Optional: key file as a second factor
//! # key_file = "/home/alice/Passwords.keyx"
//! ```

mod cipher;
mod fido2;
mod host_file;
mod host_watch;
mod protocol;
mod ssh;

use std::io::Cursor;
use std::sync::{Mutex, MutexGuard};

use base64::Engine;
use extism_pdk::*;
use keepass::{Database, DatabaseKey, PasswordComponent};
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::*;

// ── Global state ──────────────────────────────────────────────────────────────

/// `Mutex` wrapper that recovers from poison.  WASM guests are single-threaded,
/// so poison only happens via Extism timeout traps that skip Drop handlers —
/// the data is still consistent.
struct WasmCell<T>(Mutex<T>);

impl<T> WasmCell<T> {
    const fn new(val: T) -> Self {
        Self(Mutex::new(val))
    }

    fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

static STATE: WasmCell<Option<GuestState>> = WasmCell::new(None);

struct GuestState {
    config: GuestConfig,
    /// `None` when locked.
    auth: Option<AuthState>,
}

struct GuestConfig {
    provider_id: String,
    /// Host path to the `.kdbx` file.
    path: String,
    /// Optional host path to a key file.
    key_file: Option<String>,
}

#[derive(PartialEq, Eq)]
struct SourceFiles {
    database: host_file::StatResponse,
    key_file: Option<host_file::StatResponse>,
}

impl SourceFiles {
    fn stat(config: &GuestConfig) -> Result<Self, String> {
        let database = host_file::stat(&config.path).map_err(|e| format!("stat: {e}"))?;
        let key_file = config
            .key_file
            .as_deref()
            .map(host_file::stat)
            .transpose()
            .map_err(|e| format!("stat key file: {e}"))?;
        Ok(Self { database, key_file })
    }

    fn needs_reload(&self, previous: Option<&Self>, notified: bool) -> bool {
        // A watch event is authoritative even when the filesystem has coarse
        // timestamps or the host only reports whole seconds.
        notified || previous != Some(self)
    }
}

/// Unlocked state — holds the decrypted KeePass database in memory.
struct AuthState {
    db: Database,
    /// Sample before reading so a save during decryption is caught on sync.
    sources: Option<SourceFiles>,
    /// Epoch seconds when the database was loaded — exposed via `status`.
    last_sync_epoch_secs: u64,
    /// Verified password factor for reopening the live file after a save.
    /// A key-file-only database has no password factor to enroll.
    password_component: Option<PasswordComponent>,
}

// ── plugin_manifest ───────────────────────────────────────────────────────────

// Export the Extism ABI only on WASM; native unit tests have no Extism host.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn plugin_manifest(_: ()) -> FnResult<Json<PluginManifest>> {
    Ok(Json(serde_json::from_str(include_str!(
        "../manifest.json"
    ))?))
}

// ── init ──────────────────────────────────────────────────────────────────────

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn init(Json(req): Json<InitRequest>) -> FnResult<Json<InitResponse>> {
    let path = match req.options.get("path").and_then(|v| v.as_str()) {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => {
            return Ok(Json(InitResponse {
                ok: false,
                error: Some("'path' option is required".into()),
            }));
        }
    };

    let key_file = req
        .options
        .get("key_file")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let config = GuestConfig {
        provider_id: req.provider_id,
        path,
        key_file,
    };

    let mut guard = STATE.lock();
    *guard = Some(GuestState { config, auth: None });

    Ok(Json(InitResponse {
        ok: true,
        error: None,
    }))
}

// ── status ────────────────────────────────────────────────────────────────────

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn status(_: ()) -> FnResult<Json<StatusResponse>> {
    let guard = STATE.lock();
    let (locked, last_sync) = match guard.as_ref().and_then(|s| s.auth.as_ref()) {
        Some(auth) => (false, Some(auth.last_sync_epoch_secs)),
        None => (true, None),
    };
    Ok(Json(StatusResponse {
        locked,
        last_sync_epoch_secs: last_sync,
    }))
}

// ── unlock ────────────────────────────────────────────────────────────────────

fn open_database(
    path: &str,
    key_file: Option<&str>,
    password_component: Option<&PasswordComponent>,
) -> Result<Database, String> {
    info!("kdbx: reading file '{}'", path);
    let bytes = host_file::read(path).map_err(|e| format!("read '{path}': {e}"))?;
    info!("kdbx: read {} bytes; building key", bytes.len());

    if password_component.is_none() && key_file.is_none() {
        return Err("master password or key file required".into());
    }
    let mut key = DatabaseKey::new();
    if let Some(component) = password_component {
        key = key.with_password_component(component.clone());
    }
    if let Some(kf_path) = key_file {
        let kf_bytes =
            host_file::read(kf_path).map_err(|e| format!("read key file '{kf_path}': {e}"))?;
        key = key
            .with_keyfile(&mut Cursor::new(kf_bytes))
            .map_err(|e| format!("invalid key file '{kf_path}': {e}"))?;
    }

    info!("kdbx: starting Database::open (Argon2 KDF + decrypt + parse)");
    let db = Database::open(&mut Cursor::new(bytes), key)
        .map_err(|e| format!("kdbx open failed: {e}"))?;
    info!(
        "kdbx: open complete; entry count = {}",
        db.iter_all_entries().count()
    );
    Ok(db)
}

fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn unlock(Json(mut req): Json<UnlockRequest>) -> FnResult<Json<SimpleResponse>> {
    let component =
        (!req.password.is_empty()).then(|| PasswordComponent::from_password(&req.password));
    req.password.zeroize();
    open_live_database(component)
}

/// The host requests this only after fresh provider authentication.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn export_unlock_credential_v1(_: ()) -> FnResult<Json<Option<Zeroizing<[u8; 32]>>>> {
    Ok(Json(
        STATE
            .lock()
            .as_ref()
            .and_then(|state| state.auth.as_ref())
            .and_then(|auth| auth.password_component.as_ref())
            .map(|component| Zeroizing::new(*component.as_bytes())),
    ))
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn unlock_with_credential_v1(
    Json(credential): Json<Zeroizing<[u8; 32]>>,
) -> FnResult<Json<SimpleResponse>> {
    open_live_database(Some(PasswordComponent::from_bytes(*credential)))
}

fn open_live_database(component: Option<PasswordComponent>) -> FnResult<Json<SimpleResponse>> {
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else {
        return Ok(Json(SimpleResponse {
            ok: false,
            error: Some("plugin not initialised".into()),
            error_kind: Some(ErrorKind::Unavailable),
            two_factor_methods: None,
        }));
    };
    let path = &state.config.path;
    let key_file = state.config.key_file.as_deref();
    let sources = SourceFiles::stat(&state.config).ok();
    match open_database(path, key_file, component.as_ref()) {
        Ok(db) => {
            state.auth = Some(AuthState {
                db,
                sources,
                last_sync_epoch_secs: now_epoch_secs(),
                password_component: component,
            });
            // Subscribe to host filesystem events for the kdbx (and the key
            // file, if any).  Failure here is non-fatal — we still fall back
            // to checking both files' metadata on each sync().
            if let Err(e) = host_watch::watch(path) {
                info!("host_watch: register failed for kdbx: {e}");
            }
            if let Some(kf) = key_file
                && let Err(e) = host_watch::watch(kf)
            {
                info!("host_watch: register failed for key file: {e}");
            }
            Ok(Json(SimpleResponse {
                ok: true,
                error: None,
                error_kind: None,
                two_factor_methods: None,
            }))
        }
        Err(msg) => {
            // Heuristic: keepass-rs returns an InvalidKey-shaped error string
            // for wrong password / wrong key file.  Map that to AuthFailed
            // so the rosec auth flow re-prompts for the master password
            // rather than treating it as an unavailable provider.
            let kind = if msg.contains("InvalidKey")
                || msg.contains("Incorrect key")
                || msg.to_lowercase().contains("incorrect password")
                || msg.contains("HmacBlock")
            {
                ErrorKind::AuthFailed
            } else {
                ErrorKind::Unavailable
            };
            Ok(Json(SimpleResponse {
                ok: false,
                error: Some(msg),
                error_kind: Some(kind),
                two_factor_methods: None,
            }))
        }
    }
}

// ── lock ──────────────────────────────────────────────────────────────────────

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn lock(_: ()) -> FnResult<Json<SimpleResponse>> {
    let mut guard = STATE.lock();
    if let Some(state) = guard.as_mut() {
        // Drop the in-memory database — keepass-rs holds secrets in
        // SecretBox/Zeroizing types that scrub on Drop.
        state.auth = None;
    }
    Ok(Json(SimpleResponse {
        ok: true,
        error: None,
        error_kind: None,
        two_factor_methods: None,
    }))
}

// ── host_watch event handler ──────────────────────────────────────────────────

/// Payload format must match `rosec_wasm::host_watch::WatchEvent`.
#[derive(Debug, serde::Deserialize)]
pub struct WatchEvent {
    path: String,
    kind: String,
}

/// Reopen the database when either file changes. The caller must clear
/// `state.auth` on stat or decrypt failure.
fn try_redecrypt(state: &mut GuestState, notified: bool) -> Result<(), String> {
    let Some(auth) = state.auth.as_mut() else {
        return Ok(());
    };
    let sources = SourceFiles::stat(&state.config)?;
    if sources.needs_reload(auth.sources.as_ref(), notified) {
        auth.db = open_database(
            &state.config.path,
            state.config.key_file.as_deref(),
            auth.password_component.as_ref(),
        )?;
        auth.sources = Some(sources);
    }
    auth.last_sync_epoch_secs = now_epoch_secs();
    Ok(())
}

/// Called by the host whenever a file we registered via `host_watch::watch`
/// changes on disk.  Triggers an immediate re-decrypt with the cached
/// master password.  Failure clears `auth` so the next call surfaces an
/// auth error rather than serving stale data.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn on_path_changed(Json(evt): Json<WatchEvent>) -> FnResult<()> {
    info!("on_path_changed: {} {}", evt.kind, evt.path);
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else {
        return Ok(());
    };
    if let Err(msg) = try_redecrypt(state, true) {
        warn!("on_path_changed: re-decrypt failed, locking provider: {msg}");
        state.auth = None;
    }
    Ok(())
}

// ── sync ──────────────────────────────────────────────────────────────────────

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn sync(_: ()) -> FnResult<Json<SimpleResponse>> {
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else {
        return Ok(Json(SimpleResponse {
            ok: false,
            error: Some("plugin not initialised".into()),
            error_kind: Some(ErrorKind::Unavailable),
            two_factor_methods: None,
        }));
    };
    if state.auth.is_none() {
        // Locked — sync is a no-op until next unlock.
        return Ok(Json(SimpleResponse {
            ok: true,
            error: None,
            error_kind: None,
            two_factor_methods: None,
        }));
    }

    match try_redecrypt(state, false) {
        Ok(()) => Ok(Json(SimpleResponse {
            ok: true,
            error: None,
            error_kind: None,
            two_factor_methods: None,
        })),
        Err(msg) => {
            // Re-decrypt failed.  Usually means the master password was
            // rotated externally (File → Database settings → Database
            // credentials).  Drop AuthState so the next call forces a
            // re-auth with the new password.
            warn!("kdbx: re-decrypt failed, locking provider: {msg}");
            state.auth = None;
            Ok(Json(SimpleResponse {
                ok: false,
                error: Some(format!(
                    "kdbx file changed on disk and re-decrypt failed ({msg}) — \
                     re-authenticate to continue"
                )),
                error_kind: Some(ErrorKind::AuthFailed),
                two_factor_methods: None,
            }))
        }
    }
}

// ── helpers for item-level functions ─────────────────────────────────────────

fn with_db<R>(f: impl FnOnce(&str, &Database) -> R) -> Result<R, (String, ErrorKind)> {
    let guard = STATE.lock();
    let state = guard
        .as_ref()
        .ok_or(("plugin not initialised".to_string(), ErrorKind::Unavailable))?;
    let auth = state
        .auth
        .as_ref()
        .ok_or(("provider locked".to_string(), ErrorKind::Locked))?;
    Ok(f(&state.config.provider_id, &auth.db))
}

fn lookup_entry_by_id<'a>(db: &'a Database, id: &str) -> Option<keepass::db::EntryRef<'a>> {
    let target = uuid::Uuid::parse_str(id).ok()?;
    db.entry(target.into())
}

fn matches_filter(
    attrs: &std::collections::HashMap<String, String>,
    filter: &std::collections::HashMap<String, String>,
) -> bool {
    filter
        .iter()
        .all(|(k, want)| attrs.get(k.as_str()).is_some_and(|got| got == want))
}

// ── list_items / search ───────────────────────────────────────────────────────

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn list_items(_: ()) -> FnResult<Json<ItemListResponse>> {
    match with_db(|provider_id, db| {
        db.iter_all_entries()
            .map(|e| cipher::entry_to_item_meta(provider_id, db, &e))
            .collect::<Vec<_>>()
    }) {
        Ok(items) => Ok(Json(ItemListResponse {
            ok: true,
            error: None,
            error_kind: None,
            items,
        })),
        Err((msg, kind)) => Ok(Json(ItemListResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(kind),
            items: vec![],
        })),
    }
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn search(Json(req): Json<SearchRequest>) -> FnResult<Json<ItemListResponse>> {
    match with_db(|provider_id, db| {
        db.iter_all_entries()
            .map(|e| cipher::entry_to_item_meta(provider_id, db, &e))
            .filter(|item| matches_filter(&item.attributes, &req.attributes))
            .collect::<Vec<_>>()
    }) {
        Ok(items) => Ok(Json(ItemListResponse {
            ok: true,
            error: None,
            error_kind: None,
            items,
        })),
        Err((msg, kind)) => Ok(Json(ItemListResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(kind),
            items: vec![],
        })),
    }
}

// ── attribute access ──────────────────────────────────────────────────────────

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn get_item_attributes(
    Json(req): Json<ItemIdRequest>,
) -> FnResult<Json<ItemAttributesResponse>> {
    let result = with_db(|provider_id, db| {
        lookup_entry_by_id(db, &req.id).map(|entry| {
            (
                cipher::build_public_attrs(provider_id, db, &entry),
                cipher::build_secret_names(&entry),
            )
        })
    });

    match result {
        Ok(Some((public, secret_names))) => Ok(Json(ItemAttributesResponse {
            ok: true,
            error: None,
            error_kind: None,
            public,
            secret_names,
        })),
        Ok(None) => Ok(Json(ItemAttributesResponse {
            ok: false,
            error: Some(format!("item not found: {}", req.id)),
            error_kind: Some(ErrorKind::NotFound),
            public: Default::default(),
            secret_names: vec![],
        })),
        Err((msg, kind)) => Ok(Json(ItemAttributesResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(kind),
            public: Default::default(),
            secret_names: vec![],
        })),
    }
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn get_secret_attr(Json(req): Json<SecretAttrRequest>) -> FnResult<Json<SecretAttrResponse>> {
    let bytes_result = with_db(|_, db| {
        lookup_entry_by_id(db, &req.id).and_then(|e| cipher::resolve_secret(&e, &req.attr))
    });

    match bytes_result {
        Ok(Some(bytes)) => {
            // Encode to base64 for transit, then drop the plaintext buffer
            // (Zeroizing scrubs on drop).  The base64 string itself is a
            // separate allocation owned by the response and serialized
            // through extism — it can't be wrapped in Zeroizing across the
            // protocol boundary, but it's confined to this WASM instance's
            // linear memory, which is destroyed when the plugin exits.
            let value_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            drop(bytes);
            Ok(Json(SecretAttrResponse {
                ok: true,
                error: None,
                error_kind: None,
                value_b64: Some(value_b64),
            }))
        }
        Ok(None) => Ok(Json(SecretAttrResponse {
            ok: false,
            error: Some(format!(
                "attribute '{}' not found on item {}",
                req.attr, req.id
            )),
            error_kind: Some(ErrorKind::NotFound),
            value_b64: None,
        })),
        Err((msg, kind)) => Ok(Json(SecretAttrResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(kind),
            value_b64: None,
        })),
    }
}

// ── SSH key extraction ────────────────────────────────────────────────────────

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn list_ssh_keys(_: ()) -> FnResult<Json<SshKeyListResponse>> {
    let result = with_db(|_, db| {
        db.iter_all_entries()
            .filter_map(|e| ssh::entry_to_ssh_key_meta(db, &e))
            .collect::<Vec<_>>()
    });
    match result {
        Ok(keys) => Ok(Json(SshKeyListResponse {
            ok: true,
            error: None,
            error_kind: None,
            keys,
        })),
        Err((msg, kind)) => Ok(Json(SshKeyListResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(kind),
            keys: Vec::new(),
        })),
    }
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn get_ssh_private_key(
    Json(req): Json<SshPrivateKeyRequest>,
) -> FnResult<Json<SshPrivateKeyResponse>> {
    let pem_result = with_db(|_, db| match lookup_entry_by_id(db, &req.item_id) {
        Some(entry) => ssh::resolve_ssh_private_key(&entry),
        None => Err(format!("item not found: {}", req.item_id)),
    });

    match pem_result {
        Ok(Ok(pem)) => {
            // The clone here is unavoidable — `SshPrivateKeyResponse.pem`
            // is `Option<String>`, and serde owns the buffer it serializes.
            // The `Zeroizing<String>` source is dropped at end of scope,
            // scrubbing that one copy; the host wraps the deserialized
            // string in `Zeroizing` again on receipt.
            let response = SshPrivateKeyResponse {
                ok: true,
                error: None,
                error_kind: None,
                pem: Some(pem.to_string()),
            };
            drop(pem);
            Ok(Json(response))
        }
        Ok(Err(msg)) => Ok(Json(SshPrivateKeyResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(ErrorKind::NotFound),
            pem: None,
        })),
        Err((msg, kind)) => Ok(Json(SshPrivateKeyResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(kind),
            pem: None,
        })),
    }
}

// ── Static metadata queried once at plugin load ───────────────────────────────

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn list_fido2_credentials(_: ()) -> FnResult<Json<Fido2CredentialListResponse>> {
    let result = with_db(|_, db| {
        db.iter_all_entries()
            .filter_map(|e| fido2::entry_to_fido2_meta(&e))
            .collect::<Vec<_>>()
    });
    match result {
        Ok(credentials) => Ok(Json(Fido2CredentialListResponse {
            ok: true,
            error: None,
            error_kind: None,
            credentials,
        })),
        Err((msg, kind)) => Ok(Json(Fido2CredentialListResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(kind),
            credentials: Vec::new(),
        })),
    }
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn get_fido2_key(Json(req): Json<Fido2KeyRequest>) -> FnResult<Json<Fido2KeyResponse>> {
    let pem_result = with_db(|_, db| match lookup_entry_by_id(db, &req.item_id) {
        Some(entry) => fido2::resolve_fido2_key(&entry, &req.credential_id),
        None => Err(format!("item not found: {}", req.item_id)),
    });

    match pem_result {
        Ok(Ok(pem)) => {
            // Same unavoidable clone as get_ssh_private_key: serde owns the
            // buffer; the Zeroizing source scrubs its copy on drop and the
            // host re-wraps on receipt.
            let response = Fido2KeyResponse {
                ok: true,
                error: None,
                error_kind: None,
                pem: Some(pem.to_string()),
            };
            drop(pem);
            Ok(Json(response))
        }
        Ok(Err(msg)) => Ok(Json(Fido2KeyResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(ErrorKind::NotFound),
            pem: None,
        })),
        Err((msg, kind)) => Ok(Json(Fido2KeyResponse {
            ok: false,
            error: Some(msg),
            error_kind: Some(kind),
            pem: None,
        })),
    }
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn capabilities(_: ()) -> FnResult<Json<CapabilitiesResponse>> {
    Ok(Json(CapabilitiesResponse {
        capabilities: serde_json::from_str(include_str!("../capabilities.json"))?,
    }))
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn auth_fields(_: ()) -> FnResult<Json<AuthFieldsResponse>> {
    // When a key file is configured the master password becomes optional
    // (KeePassXC permits key-file-only authentication).  When no key file
    // is configured the password is the sole factor and is required.
    let has_key_file = STATE
        .lock()
        .as_ref()
        .map(|s| s.config.key_file.is_some())
        .unwrap_or(false);

    Ok(Json(AuthFieldsResponse {
        fields: vec![WasmAuthField {
            id: "password".into(),
            label: if has_key_file {
                "Master password (leave empty if key file is the sole factor)".into()
            } else {
                "Master password".into()
            },
            placeholder: String::new(),
            required: !has_key_file,
            kind: "password".into(),
        }],
    }))
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn registration_info(_: ()) -> FnResult<Json<RegistrationInfoResponse>> {
    Ok(Json(RegistrationInfoResponse {
        has_registration: false,
        instructions: None,
        fields: vec![],
    }))
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn attribute_descriptors(_: ()) -> FnResult<Json<AttributeDescriptorsResponse>> {
    Ok(Json(AttributeDescriptorsResponse {
        descriptors: vec![],
    }))
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn readiness_probes(_: ()) -> FnResult<Json<ReadinessProbesResponse>> {
    // No remote endpoint to probe.
    Ok(Json(ReadinessProbesResponse { probes: vec![] }))
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn get_notification_config(_: ()) -> FnResult<Json<NotificationConfigResponse>> {
    Ok(Json(NotificationConfigResponse {
        ok: true,
        error: None,
        error_kind: None,
        subscription: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reload_checks_both_files_and_honours_notifications_on_coarse_filesystems() {
        let snapshot = |db, key| SourceFiles {
            database: serde_json::from_value(db).unwrap(),
            key_file: Some(serde_json::from_value(key).unwrap()),
        };
        // Older hosts only report whole seconds and size.
        let old = serde_json::json!({"mtime_secs": 100, "size": 64});
        let saved = snapshot(old.clone(), old.clone());
        assert!(!saved.needs_reload(Some(&saved), false));
        assert!(saved.needs_reload(Some(&saved), true));
        assert!(saved.needs_reload(None, false));
        let mut changed = old.clone();
        changed["revision"] = 42.into();
        assert!(snapshot(changed.clone(), old.clone()).needs_reload(Some(&saved), false));
        assert!(snapshot(old, changed).needs_reload(Some(&saved), false));
    }

    #[test]
    fn lookup_uses_the_entry_uuid_and_rejects_unknown_ids() {
        let mut db = Database::new();
        let first = db.root_mut().add_entry().id();
        let second = db.root_mut().add_entry().id();
        for id in [first, second] {
            let key = id.uuid().to_string();
            assert_eq!(lookup_entry_by_id(&db, &key).map(|e| e.id()), Some(id));
        }
        assert!(lookup_entry_by_id(&db, "invalid").is_none());
        assert!(lookup_entry_by_id(&db, &uuid::Uuid::nil().to_string()).is_none());
    }
}
