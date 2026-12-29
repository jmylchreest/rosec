//! Bitwarden Secrets Manager WASM guest plugin for rosec.
//!
//! This is the Extism guest that implements the Bitwarden Secrets Manager
//! provider.  It exports plugin functions that the `rosec-wasm` host crate
//! calls via `Plugin::call()`.
//!
//! # Architecture
//!
//! - **Global state**: A `Mutex<Option<GuestState>>` holds the plugin state.
//!   `init` populates `GuestConfig`; `unlock` populates `AuthState`.
//! - **No async**: All functions are synchronous — HTTP goes through
//!   `extism_pdk::http::request`.
//! - **Credential persistence**: The host handles access token persistence
//!   via `rosec-wasm/src/wasm_cred.rs`.  The guest receives the raw access
//!   token in `UnlockRequest.registration_fields["access_token"]`.
//! - **SM-specific**: Exports `check_remote_changed` (not in PM guest) for
//!   delta-sync without a full secrets re-fetch.

mod api;
mod crypto;
mod error;
mod protocol;

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use extism_pdk::*;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::api::{AccessToken, DecryptedSecret, SmUrls, fetch_secrets};
use crate::error::SmError;
use crate::protocol::*;

// ═══════════════════════════════════════════════════════════════════
// Global state
// ═══════════════════════════════════════════════════════════════════

/// A `Mutex` wrapper that ignores poison.
///
/// WASM guests are **single-threaded** — there are no concurrent mutations.
/// The only way the inner `Mutex` becomes poisoned is when an Extism timeout
/// fires a WASM trap that kills execution without unwinding Rust destructors
/// (so `MutexGuard::drop` never runs).  Because the guest is single-threaded,
/// the data behind the lock is always in a consistent state after such a trap
/// — there was never a second thread racing to observe a half-written value.
///
/// `WasmCell::lock()` therefore returns the guard directly (no `Result`),
/// recovering from poison via `unwrap_or_else(|e| e.into_inner())`.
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
    auth: Option<AuthState>,
}

struct GuestConfig {
    provider_id: String,
    org_id: String,
    urls: SmUrls,
    scoped_sm_cache: bool,
}

/// Secret data from a live session or the host's encrypted offline cache.
struct AuthState {
    secrets: Vec<DecryptedSecret>,
    secret_index: OnceCell<HashMap<String, usize>>,
    last_sync_epoch_secs: u64,
    session: Option<OnlineSession>,
}

impl AuthState {
    fn replace_secrets(&mut self, secrets: Vec<DecryptedSecret>) {
        self.secret_index.take();
        self.secrets = secrets;
    }

    fn secret_by_id(&self, id: &str) -> Option<&DecryptedSecret> {
        let index = self.secret_index.get_or_init(|| {
            let mut positions = HashMap::with_capacity(self.secrets.len());
            for (i, secret) in self.secrets.iter().enumerate() {
                // Preserve the first match even if the online response has duplicates.
                positions.entry(secret.id.clone()).or_insert(i);
            }
            positions
        });
        index.get(id).map(|&i| &self.secrets[i])
    }
}

struct OnlineSession {
    access_token: Zeroizing<String>,
    bearer: Zeroizing<String>,
    bearer_expires_at_epoch: u64,
}

const CACHE_VERSION: u32 = 2;
const MAX_SNAPSHOT_BYTES: usize = 24 * 1024 * 1024;
const MAX_ENCODED_SNAPSHOT_BYTES: usize = MAX_SNAPSHOT_BYTES.div_ceil(3) * 4;
const MAX_SNAPSHOT_SECRETS: usize = 100_000;

#[derive(Deserialize)]
struct OfflineSnapshot {
    version: u32,
    organization_id: String,
    last_sync_epoch_secs: u64,
    #[serde(deserialize_with = "read_snapshot_secrets")]
    secrets: Vec<DecryptedSecret>,
}

fn read_snapshot_secrets<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<DecryptedSecret>, D::Error> {
    struct Secrets;
    impl<'de> serde::de::Visitor<'de> for Secrets {
        type Value = Vec<DecryptedSecret>;

        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            fmt.write_str("a bounded array of secrets")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            // MessagePack declares the count up front. Grow only for records
            // actually present so a truncated array cannot reserve its declared size.
            if seq
                .size_hint()
                .is_none_or(|count| count > MAX_SNAPSHOT_SECRETS)
            {
                return Err(serde::de::Error::custom("Invalid snapshot item count"));
            }
            let mut secrets = Vec::new();
            while let Some(secret) = seq.next_element()? {
                secrets.push(secret);
            }
            Ok(secrets)
        }
    }
    deserializer.deserialize_seq(Secrets)
}

impl OfflineSnapshot {
    fn decode(blob: &str, organization_id: &str) -> Option<Self> {
        if blob.len() > MAX_ENCODED_SNAPSHOT_BYTES {
            return None;
        }
        let mut bytes = Zeroizing::new(vec![0; base64::decoded_len_estimate(blob.len())]);
        let length = B64.decode_slice(blob, bytes.as_mut_slice()).ok()?;
        if length > MAX_SNAPSHOT_BYTES {
            return None;
        }
        // The slice reader borrows string bytes, including quotes and newlines.
        let snapshot: Self = rmp_serde::from_slice(&bytes[..length]).ok()?;
        let mut ids = HashSet::new();
        if snapshot.version != CACHE_VERSION
            || snapshot.organization_id != organization_id
            || !snapshot
                .secrets
                .iter()
                .all(|secret| !secret.id.is_empty() && ids.insert(secret.id.as_str()))
        {
            return None;
        }
        Some(snapshot)
    }
}

/// Allow time for an in-flight delta request to finish before the bearer expires.
const BEARER_REFRESH_MARGIN_SECS: u64 = 300;

// ═══════════════════════════════════════════════════════════════════
// Constants
// ═══════════════════════════════════════════════════════════════════

/// Attribute key for item type — mirrors `rosec_core::ATTR_TYPE`.
const ATTR_TYPE: &str = "rosec:type";

// ═══════════════════════════════════════════════════════════════════
// Helpers
// ═══════════════════════════════════════════════════════════════════

/// Build a `WasmItemMeta` from a decrypted SM secret.
fn secret_to_wasm_meta(provider_id: &str, secret: &DecryptedSecret) -> WasmItemMeta {
    let mut attributes = HashMap::new();
    attributes.insert(ATTR_TYPE.to_string(), "secret".to_string());
    attributes.insert("sm.key".to_string(), secret.key.clone());
    attributes.insert("sm.id".to_string(), secret.id.clone());
    if let Some(pid) = &secret.project_id {
        attributes.insert("sm.project_id".to_string(), pid.clone());
    }
    if let Some(name) = &secret.project_name {
        attributes.insert("sm.project".to_string(), name.clone());
    }
    // Inject provider_id for the host
    attributes.insert("rosec:provider".to_string(), provider_id.to_string());

    WasmItemMeta {
        id: secret.id.clone(),
        label: secret.key.clone(),
        attributes,
        created_epoch_secs: None,
        modified_epoch_secs: None,
    }
}

/// Get the secret bytes for a decrypted secret.
///
/// Returns `value` if non-empty, otherwise falls back to `note`.
fn secret_value_b64(secret: &DecryptedSecret) -> String {
    let src = if !secret.value.is_empty() {
        secret.value.as_bytes()
    } else {
        secret.note.as_bytes()
    };
    B64.encode(src)
}

/// Return current Unix epoch seconds (using WASM-compatible SystemTime).
fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn simple_err(e: &SmError) -> SimpleResponse {
    SimpleResponse {
        ok: false,
        error: Some(e.to_string()),
        error_kind: Some(e.to_error_kind()),
        two_factor_methods: None,
    }
}

fn simple_ok() -> SimpleResponse {
    SimpleResponse {
        ok: true,
        error: None,
        error_kind: None,
        two_factor_methods: None,
    }
}

/// Resolve `SmUrls` from provider options.
fn urls_from_options(options: &HashMap<String, serde_json::Value>) -> SmUrls {
    if let Some(base) = options.get("server_url").and_then(|v| v.as_str()) {
        SmUrls::from_base(base)
    } else {
        let region = options
            .get("region")
            .and_then(|v| v.as_str())
            .unwrap_or("us");
        match region.to_ascii_lowercase().as_str() {
            "eu" => SmUrls::official_eu(),
            _ => SmUrls::official_us(),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════
// Plugin function exports
// ═══════════════════════════════════════════════════════════════════

/// Return the plugin manifest for discovery.
///
/// Called by the host **before** `init` — no global state is accessed.
// Export the Extism ABI only on WASM; native unit tests have no Extism host.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn plugin_manifest(_: ()) -> FnResult<Json<PluginManifest>> {
    Ok(Json(serde_json::from_str(include_str!(
        "../manifest.json"
    ))?))
}

/// Initialise the plugin with provider configuration.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn init(Json(req): Json<InitRequest>) -> FnResult<Json<InitResponse>> {
    let org_id = req
        .options
        .get("organization_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    if org_id.is_empty() {
        return Ok(Json(InitResponse {
            ok: false,
            error: Some("missing required option: organization_id".to_string()),
        }));
    }

    let urls = urls_from_options(&req.options);

    let config = GuestConfig {
        provider_id: req.provider_id.clone(),
        org_id,
        urls,
        scoped_sm_cache: req.scoped_sm_cache,
    };

    extism_pdk::info!(
        "bitwarden-sm plugin initialised: provider_id={}",
        req.provider_id
    );

    let mut guard = STATE.lock();
    *guard = Some(GuestState { config, auth: None });

    Ok(Json(InitResponse {
        ok: true,
        error: None,
    }))
}

/// Return the current provider status (locked/unlocked + last sync time).
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn status(_input: ()) -> FnResult<Json<StatusResponse>> {
    let guard = STATE.lock();

    let Some(state) = guard.as_ref() else {
        return Ok(Json(StatusResponse {
            locked: true,
            last_sync_epoch_secs: None,
        }));
    };

    match &state.auth {
        Some(auth) => Ok(Json(StatusResponse {
            locked: false,
            last_sync_epoch_secs: Some(auth.last_sync_epoch_secs),
        })),
        None => Ok(Json(StatusResponse {
            locked: true,
            last_sync_epoch_secs: None,
        })),
    }
}

/// Unlock the SM provider.
///
/// The raw access token is provided in `registration_fields["access_token"]`.
/// The host persists it encrypted between sessions and passes it back here.
///
/// If `registration_fields` is absent or empty, return `RegistrationRequired`
/// so the host prompts the user to enter their access token.
pub fn unlock(Json(req): Json<UnlockRequest>) -> FnResult<Json<SimpleResponse>> {
    let mut guard = STATE.lock();

    let Some(state) = guard.as_mut() else {
        return Ok(Json(SimpleResponse {
            ok: false,
            error: Some("plugin not initialised".to_string()),
            error_kind: Some(ErrorKind::Other),
            two_factor_methods: None,
        }));
    };

    // Extract access token from registration_fields.
    let raw_token = req
        .registration_fields
        .as_ref()
        .and_then(|fields| fields.access_token.as_ref())
        .map(|token| token.as_str())
        .unwrap_or("");

    if raw_token.is_empty() {
        // No token supplied — host must provide one via registration.
        return Ok(Json(SimpleResponse {
            ok: false,
            error: Some("access token required".to_string()),
            error_kind: Some(ErrorKind::RegistrationRequired),
            two_factor_methods: None,
        }));
    }

    let token = match AccessToken::parse(raw_token) {
        Ok(t) => t,
        Err(e) => {
            extism_pdk::warn!("SM access token parse failed: {e}");
            return Ok(Json(SimpleResponse {
                ok: false,
                error: Some(format!("invalid access token: {e}")),
                error_kind: Some(ErrorKind::AuthFailed),
                two_factor_methods: None,
            }));
        }
    };

    match fetch_secrets(&state.config.urls, &token, &state.config.org_id) {
        Ok((bearer, expires_in, secrets)) => {
            let count = secrets.len();
            let now = now_epoch_secs();
            state.auth = Some(AuthState {
                secrets,
                secret_index: OnceCell::new(),
                last_sync_epoch_secs: now,
                session: Some(OnlineSession {
                    access_token: Zeroizing::new(raw_token.to_string()),
                    bearer,
                    bearer_expires_at_epoch: now.saturating_add(expires_in),
                }),
            });
            extism_pdk::info!(
                "SM provider unlocked: provider_id={} secrets={count}",
                state.config.provider_id
            );
            Ok(Json(simple_ok()))
        }
        Err(e) => {
            extism_pdk::warn!("SM unlock failed: {e}");
            Ok(Json(simple_err(&e)))
        }
    }
}

/// Lock the provider — drop all sensitive state.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn lock(_input: ()) -> FnResult<Json<SimpleResponse>> {
    let mut guard = STATE.lock();

    if let Some(state) = guard.as_mut() {
        state.auth = None;
        extism_pdk::info!("SM provider locked");
    }

    Ok(Json(simple_ok()))
}

/// Re-sync secrets from the Bitwarden SM API using the cached access token.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn sync(_input: ()) -> FnResult<Json<SimpleResponse>> {
    let mut guard = STATE.lock();

    let Some(state) = guard.as_mut() else {
        return Ok(Json(SimpleResponse {
            ok: false,
            error: Some("plugin not initialised".to_string()),
            error_kind: Some(ErrorKind::Unavailable),
            two_factor_methods: None,
        }));
    };

    let Some(auth) = state.auth.as_mut() else {
        return Ok(Json(SimpleResponse {
            ok: false,
            error: Some("provider is locked".to_string()),
            error_kind: Some(ErrorKind::Locked),
            two_factor_methods: None,
        }));
    };

    let Some(session) = auth.session.as_mut() else {
        return Ok(Json(SimpleResponse {
            ok: false,
            error: Some("Unlock again online to refresh the cached secrets".into()),
            error_kind: Some(ErrorKind::Unavailable),
            two_factor_methods: None,
        }));
    };
    let token = match AccessToken::parse(&session.access_token) {
        Ok(t) => t,
        Err(e) => {
            extism_pdk::warn!("SM sync: access token parse failed: {e}");
            return Ok(Json(SimpleResponse {
                ok: false,
                error: Some(format!("access token parse: {e}")),
                error_kind: Some(ErrorKind::AuthFailed),
                two_factor_methods: None,
            }));
        }
    };

    match fetch_secrets(&state.config.urls, &token, &state.config.org_id) {
        Ok((bearer, expires_in, secrets)) => {
            let count = secrets.len();
            let now = now_epoch_secs();
            session.bearer = bearer;
            session.bearer_expires_at_epoch = now.saturating_add(expires_in);
            auth.replace_secrets(secrets);
            auth.last_sync_epoch_secs = now;
            extism_pdk::info!("SM secrets synced: secrets={count}");
            Ok(Json(simple_ok()))
        }
        Err(e) => {
            extism_pdk::warn!("SM sync failed: {e}");
            Ok(Json(simple_err(&e)))
        }
    }
}

/// List all SM secrets as item metadata.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn list_items(_input: ()) -> FnResult<Json<ItemListResponse>> {
    let guard = STATE.lock();

    let Some(state) = guard.as_ref() else {
        return Ok(Json(ItemListResponse {
            ok: false,
            error: Some("plugin not initialised".to_string()),
            error_kind: Some(ErrorKind::Unavailable),
            items: Vec::new(),
        }));
    };

    let Some(auth) = &state.auth else {
        return Ok(Json(ItemListResponse {
            ok: false,
            error: Some("provider is locked".to_string()),
            error_kind: Some(ErrorKind::Locked),
            items: Vec::new(),
        }));
    };

    let provider_id = &state.config.provider_id;
    let items: Vec<WasmItemMeta> = auth
        .secrets
        .iter()
        .map(|s| secret_to_wasm_meta(provider_id, s))
        .collect();

    Ok(Json(ItemListResponse {
        ok: true,
        error: None,
        error_kind: None,
        items,
    }))
}

/// Search for SM secrets matching the given attributes.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn search(Json(req): Json<SearchRequest>) -> FnResult<Json<ItemListResponse>> {
    let guard = STATE.lock();

    let Some(state) = guard.as_ref() else {
        return Ok(Json(ItemListResponse {
            ok: false,
            error: Some("plugin not initialised".to_string()),
            error_kind: Some(ErrorKind::Unavailable),
            items: Vec::new(),
        }));
    };

    let Some(auth) = &state.auth else {
        return Ok(Json(ItemListResponse {
            ok: false,
            error: Some("provider is locked".to_string()),
            error_kind: Some(ErrorKind::Locked),
            items: Vec::new(),
        }));
    };

    let provider_id = &state.config.provider_id;
    let items: Vec<WasmItemMeta> = auth
        .secrets
        .iter()
        .filter_map(|s| {
            let meta = secret_to_wasm_meta(provider_id, s);
            if req
                .attributes
                .iter()
                .all(|(k, v)| meta.attributes.get(k) == Some(v))
            {
                Some(meta)
            } else {
                None
            }
        })
        .collect();

    Ok(Json(ItemListResponse {
        ok: true,
        error: None,
        error_kind: None,
        items,
    }))
}

/// Return public attributes + secret attribute names for a secret.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn get_item_attributes(
    Json(req): Json<ItemIdRequest>,
) -> FnResult<Json<ItemAttributesResponse>> {
    let guard = STATE.lock();

    let Some(state) = guard.as_ref() else {
        return Ok(Json(ItemAttributesResponse {
            ok: false,
            error: Some("plugin not initialised".to_string()),
            error_kind: Some(ErrorKind::Unavailable),
            public: HashMap::new(),
            secret_names: Vec::new(),
        }));
    };

    let Some(auth) = &state.auth else {
        return Ok(Json(ItemAttributesResponse {
            ok: false,
            error: Some("provider is locked".to_string()),
            error_kind: Some(ErrorKind::Locked),
            public: HashMap::new(),
            secret_names: Vec::new(),
        }));
    };

    let secret = auth.secret_by_id(&req.id);

    let Some(secret) = secret else {
        return Ok(Json(ItemAttributesResponse {
            ok: false,
            error: Some(format!("secret not found: {}", req.id)),
            error_kind: Some(ErrorKind::NotFound),
            public: HashMap::new(),
            secret_names: Vec::new(),
        }));
    };

    let meta = secret_to_wasm_meta(&state.config.provider_id, secret);

    Ok(Json(ItemAttributesResponse {
        ok: true,
        error: None,
        error_kind: None,
        public: meta.attributes,
        secret_names: vec!["password".to_string()],
    }))
}

/// Return the secret bytes for a named attribute of a secret.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn get_secret_attr(Json(req): Json<SecretAttrRequest>) -> FnResult<Json<SecretAttrResponse>> {
    let guard = STATE.lock();

    let Some(state) = guard.as_ref() else {
        return Ok(Json(SecretAttrResponse {
            ok: false,
            error: Some("plugin not initialised".to_string()),
            error_kind: Some(ErrorKind::Unavailable),
            value_b64: None,
        }));
    };

    let Some(auth) = &state.auth else {
        return Ok(Json(SecretAttrResponse {
            ok: false,
            error: Some("provider is locked".to_string()),
            error_kind: Some(ErrorKind::Locked),
            value_b64: None,
        }));
    };

    let secret = auth.secret_by_id(&req.id);

    let Some(secret) = secret else {
        return Ok(Json(SecretAttrResponse {
            ok: false,
            error: Some(format!("secret not found: {}", req.id)),
            error_kind: Some(ErrorKind::NotFound),
            value_b64: None,
        }));
    };

    match req.attr.as_str() {
        "password" => Ok(Json(SecretAttrResponse {
            ok: true,
            error: None,
            error_kind: None,
            value_b64: Some(secret_value_b64(secret)),
        })),
        _ => Ok(Json(SecretAttrResponse {
            ok: false,
            error: Some(format!("unknown attribute: {}", req.attr)),
            error_kind: Some(ErrorKind::NotFound),
            value_b64: None,
        })),
    }
}

/// Advertise snapshots only when the host has enabled scoped storage.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn capabilities(_input: ()) -> FnResult<Json<CapabilitiesResponse>> {
    let mut capabilities: Vec<String> = serde_json::from_str(include_str!("../capabilities.json"))?;
    if STATE
        .lock()
        .as_ref()
        .is_some_and(|state| state.config.scoped_sm_cache)
    {
        capabilities.extend(serde_json::from_str::<Vec<String>>(include_str!(
            "../scoped-cache-capabilities.json"
        ))?);
    }
    Ok(Json(CapabilitiesResponse { capabilities }))
}

/// Export only secret data from a successful online unlock or sync.
pub fn export_cache(_: ()) -> FnResult<Json<ExportCacheResponse>> {
    #[derive(Serialize)]
    struct Snapshot<'a> {
        version: u32,
        organization_id: &'a str,
        last_sync_epoch_secs: u64,
        secrets: &'a [DecryptedSecret],
    }

    let guard = STATE.lock();
    if !guard
        .as_ref()
        .is_some_and(|state| state.config.scoped_sm_cache)
    {
        return Ok(Json(ExportCacheResponse {
            ok: false,
            error: Some("Scoped offline cache is disabled".into()),
            error_kind: Some(ErrorKind::NotSupported),
            blob_b64: None,
        }));
    }
    let Some((state, auth)) = guard.as_ref().and_then(|state| {
        let auth = state.auth.as_ref()?;
        auth.session.as_ref()?;
        Some((state, auth))
    }) else {
        return Ok(Json(ExportCacheResponse {
            ok: false,
            error: Some("Online snapshot required".into()),
            error_kind: Some(ErrorKind::Locked),
            blob_b64: None,
        }));
    };
    let snapshot = Snapshot {
        version: CACHE_VERSION,
        organization_id: &state.config.org_id,
        last_sync_epoch_secs: auth.last_sync_epoch_secs,
        secrets: &auth.secrets,
    };
    let bytes = if auth.secrets.len() <= MAX_SNAPSHOT_SECRETS {
        serialize_sensitive(MAX_SNAPSHOT_BYTES, |writer| {
            rmp_serde::encode::write(writer, &snapshot)
        })?
    } else {
        None
    };
    let Some(bytes) = bytes else {
        return Ok(Json(ExportCacheResponse {
            ok: false,
            error: Some("Offline snapshot exceeds the size limit".into()),
            error_kind: Some(ErrorKind::InvalidInput),
            blob_b64: None,
        }));
    };
    Ok(Json(ExportCacheResponse {
        ok: true,
        error: None,
        error_kind: None,
        blob_b64: Some(Zeroizing::new(B64.encode(bytes.as_slice()))),
    }))
}

// Size the output before writing any plaintext. Growing a Vec while serializing
// can release partially filled allocations before Zeroizing gets to wipe them.
fn serialize_sensitive<E>(
    limit: usize,
    write: impl Fn(&mut dyn std::io::Write) -> Result<(), E>,
) -> Result<Option<Zeroizing<Vec<u8>>>, E> {
    struct ByteCount(usize);
    impl std::io::Write for ByteCount {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = ByteCount(0);
    write(&mut count)?;
    if count.0 > limit {
        return Ok(None);
    }
    let mut bytes = Zeroizing::new(vec![0; count.0]);
    write(&mut bytes.as_mut_slice())?;
    Ok(Some(bytes))
}

pub fn restore_cache(Json(req): Json<RestoreCacheRequest>) -> FnResult<Json<SimpleResponse>> {
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else {
        return Ok(Json(simple_err(&SmError::Http(
            "plugin not initialised".into(),
        ))));
    };
    if !state.config.scoped_sm_cache {
        return Ok(Json(SimpleResponse {
            ok: false,
            error: Some("Scoped offline cache is disabled".into()),
            error_kind: Some(ErrorKind::NotSupported),
            two_factor_methods: None,
        }));
    }
    state.auth = None;
    let Some(snapshot) = OfflineSnapshot::decode(&req.blob_b64, &state.config.org_id) else {
        return Ok(Json(SimpleResponse {
            ok: false,
            error: Some("Invalid offline snapshot".into()),
            error_kind: Some(ErrorKind::InvalidInput),
            two_factor_methods: None,
        }));
    };
    state.auth = Some(AuthState {
        secrets: snapshot.secrets,
        secret_index: OnceCell::new(),
        last_sync_epoch_secs: snapshot.last_sync_epoch_secs,
        session: None,
    });
    Ok(Json(simple_ok()))
}

// The PDK's typed input and JSON output adapters use ordinary Vecs. These
// entry points own both serialized buffers so they can wipe them after use.
#[cfg(target_family = "wasm")]
mod sensitive_exports {
    use super::*;

    #[plugin_fn]
    pub fn unlock() -> FnResult<Json<SimpleResponse>> {
        super::unlock(Json(read_sensitive_input()?))
    }

    #[plugin_fn]
    pub fn restore_cache() -> FnResult<Json<SimpleResponse>> {
        super::restore_cache(Json(read_sensitive_input()?))
    }

    #[plugin_fn]
    pub fn export_cache() -> FnResult<Memory> {
        let Json(response) = super::export_cache(())?;
        let bytes = serialize_sensitive(MAX_ENCODED_SNAPSHOT_BYTES + 1024, |writer| {
            serde_json::to_writer(writer, &response)
        })?
        .ok_or_else(|| Error::msg("Offline snapshot response exceeds the size limit"))?;
        Ok(Memory::from_bytes(bytes.as_slice())?)
    }

    fn read_sensitive_input<T: serde::de::DeserializeOwned>() -> FnResult<T> {
        let bytes = Zeroizing::new(extism_pdk::input_bytes());
        wipe_input();
        serde_json::from_slice(&bytes)
            .map_err(|_| Error::msg("Invalid Secrets Manager request").into())
    }

    fn wipe_input() {
        #[link(wasm_import_module = "extism:host/env")]
        unsafe extern "C" {
            fn input_offset() -> u64;
        }
        let offset = unsafe { input_offset() };
        let length = unsafe { extism_pdk::extism::input_length() };
        let zeros = [0u8; 4096];
        for start in (0..length).step_by(zeros.len()) {
            let len = (length - start).min(zeros.len() as u64);
            extism_pdk::memory::internal::store(
                MemoryHandle {
                    offset: offset + start,
                    length: len,
                },
                &zeros[..len as usize],
            );
        }
    }
}

#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn readiness_probes(_: ()) -> FnResult<Json<serde_json::Value>> {
    let guard = STATE.lock();
    let probes: Vec<_> = guard
        .iter()
        .filter(|state| state.config.scoped_sm_cache)
        .map(|state| {
            serde_json::json!({
                "kind": "http",
                "url": format!("{}/alive", state.config.urls.api_url),
                "method": "GET",
                "expected_status": null,
                "timeout_secs": 5,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "probes": probes })))
}

/// Return attribute descriptors for SM secrets.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn attribute_descriptors(_input: ()) -> FnResult<Json<AttributeDescriptorsResponse>> {
    let descriptors = vec![
        WasmAttributeDescriptor {
            name: ATTR_TYPE.to_string(),
            sensitive: false,
            item_types: vec![],
            description: "Item type (always 'secret' for SM items)".to_string(),
        },
        WasmAttributeDescriptor {
            name: "sm.key".to_string(),
            sensitive: false,
            item_types: vec!["secret".to_string()],
            description: "Secret name/key in Bitwarden Secrets Manager".to_string(),
        },
        WasmAttributeDescriptor {
            name: "sm.id".to_string(),
            sensitive: false,
            item_types: vec!["secret".to_string()],
            description: "Secret UUID in Bitwarden Secrets Manager".to_string(),
        },
        WasmAttributeDescriptor {
            name: "sm.project_id".to_string(),
            sensitive: false,
            item_types: vec!["secret".to_string()],
            description: "Project UUID the secret belongs to (if any)".to_string(),
        },
        WasmAttributeDescriptor {
            name: "sm.project".to_string(),
            sensitive: false,
            item_types: vec!["secret".to_string()],
            description: "Project name the secret belongs to (if any)".to_string(),
        },
        WasmAttributeDescriptor {
            name: "password".to_string(),
            sensitive: true,
            item_types: vec!["secret".to_string()],
            description: "Secret value (falls back to note if value is empty)".to_string(),
        },
    ];

    Ok(Json(AttributeDescriptorsResponse { descriptors }))
}

/// Return registration info for first-time setup.
///
/// SM requires the user to provide their machine account access token
/// (format: `0.{uuid}.{secret}:{base64_key}`).
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn registration_info(_input: ()) -> FnResult<Json<RegistrationInfoResponse>> {
    Ok(Json(RegistrationInfoResponse {
        has_registration: true,
        instructions: Some(
            "This provider needs a Bitwarden Secrets Manager access token.\n\n\
             Generate a machine account access token in the Bitwarden Secrets Manager \
             web app and paste it below.  The token will be encrypted with your unlock \
             password and stored locally."
                .to_string(),
        ),
        fields: vec![WasmAuthField {
            id: "access_token".to_string(),
            label: "Access Token".to_string(),
            placeholder: "0.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx.xxxxxxxx\u{2026}".to_string(),
            required: true,
            kind: "secret".to_string(),
        }],
    }))
}

/// Return the unlock password field descriptor.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn auth_fields(_input: ()) -> FnResult<Json<AuthFieldsResponse>> {
    Ok(Json(AuthFieldsResponse {
        fields: vec![WasmAuthField {
            id: "password".to_string(),
            label: "Unlock Password".to_string(),
            placeholder: "Password used to protect the stored access token".to_string(),
            required: true,
            kind: "password".to_string(),
        }],
    }))
}

/// SM-specific: delta-sync check.
///
/// Returns `{ ok: true, has_changes: bool }` — `has_changes = true` means
/// secrets have changed since the last sync.  On any error, returns
/// `{ ok: true, has_changes: true }` so the host falls back to a full sync.
///
/// The host calls this before deciding whether to do a full `sync`.
#[cfg_attr(target_family = "wasm", plugin_fn)]
pub fn check_remote_changed(
    Json(req): Json<CheckRemoteChangedRequest>,
) -> FnResult<Json<CheckRemoteChangedResponse>> {
    let guard = STATE.lock();
    let now = now_epoch_secs();
    // Only the full sync fences the current registration before sending the
    // machine token and revokes local access if the identity server rejects it.
    let Some((state, session)) = guard.as_ref().and_then(|state| {
        let session = state.auth.as_ref()?.session.as_ref()?;
        (now.saturating_add(BEARER_REFRESH_MARGIN_SECS) < session.bearer_expires_at_epoch)
            .then_some((state, session))
    }) else {
        return Ok(Json(CheckRemoteChangedResponse {
            ok: true,
            error: None,
            error_kind: None,
            has_changes: true,
        }));
    };

    match crate::api::check_secrets_changed(
        &state.config.urls,
        &session.bearer,
        &state.config.org_id,
        &req.last_synced_iso8601,
    ) {
        Ok(has_changes) => {
            extism_pdk::debug!("SM delta-sync check has_changes={has_changes}");
            Ok(Json(CheckRemoteChangedResponse {
                ok: true,
                error: None,
                error_kind: None,
                has_changes,
            }))
        }
        Err(e) => {
            // Treat errors as "assume changed" — safe fallback.
            extism_pdk::warn!("SM delta-sync check failed, assuming changed: {e}");
            Ok(Json(CheckRemoteChangedResponse {
                ok: true,
                error: None,
                error_kind: None,
                has_changes: true,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_lookup_keeps_first_match_and_tracks_sync_replacement() {
        let secret = |id: &str, key: &str| DecryptedSecret {
            id: id.into(),
            key: key.into(),
            value: Zeroizing::new(String::new()),
            note: Zeroizing::new(String::new()),
            project_id: None,
            project_name: None,
        };
        let mut auth = AuthState {
            secrets: vec![
                secret("one", "first"),
                secret("one", "later"),
                secret("two", "second"),
            ],
            secret_index: OnceCell::new(),
            last_sync_epoch_secs: 0,
            session: None,
        };
        assert_eq!(auth.secret_by_id("one").unwrap().key, "first");
        assert_eq!(auth.secret_by_id("two").unwrap().key, "second");
        assert!(auth.secret_by_id("three").is_none());

        auth.replace_secrets(vec![secret("two", "updated"), secret("three", "new")]);
        assert!(auth.secret_by_id("one").is_none());
        assert_eq!(auth.secret_by_id("two").unwrap().key, "updated");
        assert_eq!(auth.secret_by_id("three").unwrap().key, "new");
    }

    #[test]
    fn snapshot_round_trips_multiline_strings_in_a_bounded_buffer() {
        let secret = (
            "s",
            "test",
            "quoted\"\nvalue",
            "line one\nλ",
            None::<&str>,
            None::<&str>,
        );
        let snapshot = (CACHE_VERSION, "fixture", 1_u64, [secret]);
        let write = |writer: &mut dyn std::io::Write| rmp_serde::encode::write(writer, &snapshot);
        let bytes = serialize_sensitive(MAX_SNAPSHOT_BYTES, write)
            .unwrap()
            .unwrap();
        assert_eq!(bytes.as_slice(), rmp_serde::to_vec(&snapshot).unwrap());
        assert!(
            serialize_sensitive(bytes.len() - 1, write)
                .unwrap()
                .is_none()
        );
        let mut encoded = B64.encode(bytes.as_slice());
        let restored = OfflineSnapshot::decode(&encoded, "fixture").unwrap();
        assert_eq!(restored.secrets[0].value.as_str(), "quoted\"\nvalue");
        assert_eq!(restored.secrets[0].note.as_str(), "line one\nλ");
        encoded.push('!');
        assert!(OfflineSnapshot::decode(&encoded, "fixture").is_none());
    }

    #[test]
    fn offline_snapshot_validates_version_org_and_secret_ids() {
        let mut snapshot = serde_json::json!({
            "version": CACHE_VERSION,
            "organization_id": "expected-org",
            "last_sync_epoch_secs": 42,
            "secrets": [{"id": "item", "key": "example", "value": "test", "note": ""}],
        });
        let encode = |value: &serde_json::Value| B64.encode(rmp_serde::to_vec(value).unwrap());
        assert!(
            OfflineSnapshot::decode(
                &B64.encode(serde_json::to_vec(&snapshot).unwrap()),
                "expected-org"
            )
            .is_none()
        );
        assert!(OfflineSnapshot::decode(&encode(&snapshot), "expected-org").is_some());
        assert!(OfflineSnapshot::decode(&encode(&snapshot), "different-org").is_none());
        snapshot["version"] = serde_json::json!(CACHE_VERSION + 1);
        assert!(OfflineSnapshot::decode(&encode(&snapshot), "expected-org").is_none());
        snapshot["version"] = serde_json::json!(CACHE_VERSION);
        let duplicate = snapshot["secrets"][0].clone();
        snapshot["secrets"].as_array_mut().unwrap().push(duplicate);
        assert!(OfflineSnapshot::decode(&encode(&snapshot), "expected-org").is_none());
    }

    #[test]
    fn snapshot_rejects_an_excessive_item_count() {
        let mut bytes = rmp_serde::to_vec(&(CACHE_VERSION, "fixture", 1_u64, [(); 0])).unwrap();
        assert_eq!(bytes.pop(), Some(0x90)); // Empty fixarray.
        bytes.push(0xdd); // array32.
        bytes.extend_from_slice(&(MAX_SNAPSHOT_SECRETS as u32 + 1).to_be_bytes());
        let error = rmp_serde::from_slice::<OfflineSnapshot>(&bytes)
            .err()
            .unwrap();
        assert!(error.to_string().contains("Invalid snapshot item count"));
    }
}
