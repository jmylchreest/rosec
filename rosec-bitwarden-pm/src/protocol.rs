//! JSON protocol types for host ↔ guest communication.
//!
//! These types define the wire format between the WasmProvider host and
//! WASM guest plugins.  Both sides serialize/deserialize to JSON via
//! Extism byte buffers.
//!
//! This is a duplicate of `rosec-wasm/src/protocol.rs` (the host side).
//! Keep both copies in sync.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

// ── Init / lifecycle ─────────────────────────────────────────────

/// Sent to `init` — one-time plugin configuration.
#[derive(Debug, Serialize, Deserialize)]
pub struct InitRequest {
    pub provider_id: String,
    pub provider_name: String,
    pub options: HashMap<String, serde_json::Value>,
}

/// Returned by `init`.
#[derive(Debug, Serialize, Deserialize)]
pub struct InitResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
}

// ── Status ───────────────────────────────────────────────────────

/// Returned by `status`.
#[derive(Debug, Serialize, Deserialize)]
pub struct StatusResponse {
    pub locked: bool,
    pub last_sync_epoch_secs: Option<u64>,
}

// ── Unlock / Lock ────────────────────────────────────────────────

/// Session handed from a locking guest to the next instance, in memory only.
#[derive(Serialize, Deserialize)]
pub struct ResumeSession {
    pub refresh_token: zeroize::Zeroizing<String>,
    pub protected_key: zeroize::Zeroizing<String>,
}

#[derive(Serialize, Deserialize)]
pub struct LockResponse {
    #[serde(flatten)]
    pub result: SimpleResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_session: Option<ResumeSession>,
}

/// Sent to `unlock`.
#[derive(Serialize, Deserialize)]
pub struct UnlockRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_session: Option<ResumeSession>,

    /// Optional base64-encoded provider authentication state from its separate
    /// encrypted auth store. Must never contain vault items or vault keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_state_b64: Option<zeroize::Zeroizing<String>>,

    /// The user's master password.
    pub password: String,
    /// Additional registration fields (for first-time setup).
    #[serde(default)]
    pub registration_fields: Option<HashMap<String, String>>,
    /// Additional auth fields for the current unlock attempt (e.g. a 2FA
    /// token).  Ephemeral per-unlock — not persisted across sessions.
    #[serde(default)]
    pub auth_fields: Option<HashMap<String, String>>,
}

impl std::fmt::Debug for UnlockRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockRequest")
            .field("password", &"[redacted]")
            .field(
                "registration_fields",
                &self.registration_fields.as_ref().map(|m| m.len()),
            )
            .field(
                "auth_fields",
                &self
                    .auth_fields
                    .as_ref()
                    .map(|m| m.keys().collect::<Vec<_>>()),
            )
            .finish()
    }
}

/// The host clock is independent of the account revision clock.
#[derive(Debug, Serialize, Deserialize)]
pub struct CheckRemoteChangedRequest {
    pub last_synced_iso8601: String,
}

/// An inconclusive poll requests a full sync through the normal host path.
#[derive(Debug, Serialize, Deserialize)]
pub struct CheckRemoteChangedResponse {
    pub ok: bool,
    pub has_changes: bool,
}

/// Sync can report a rejected refresh credential alongside its authentication error.
#[derive(Debug, Serialize, Deserialize)]
pub struct SyncResponse {
    #[serde(flatten)]
    pub result: SimpleResponse,
    #[serde(default)]
    pub refresh_rejected: bool,
}

/// Returned by `unlock` and `lock`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SimpleResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    /// Discriminates error kind for the host to map to ProviderError.
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    /// When `error_kind` is `TwoFactorRequired`, the available 2FA methods.
    #[serde(default)]
    pub two_factor_methods: Option<Vec<TwoFactorMethod>>,
}

/// Describes a single two-factor authentication method available for the
/// current provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwoFactorMethod {
    /// Opaque method identifier sent back to the guest in `auth_fields`.
    pub id: String,
    /// Human-readable label shown to the user.
    pub label: String,
    /// How the host should collect the credential: `"text"`, `"fido2"`,
    /// `"browser_redirect"`.
    pub prompt_kind: String,
    /// Optional challenge data for host-mediated methods.
    #[serde(default)]
    pub challenge: Option<String>,
}

// ── Items ────────────────────────────────────────────────────────

/// Returned by `list_items` and `search`.
#[derive(Debug, Serialize, Deserialize)]
pub struct ItemListResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    #[serde(default)]
    pub items: Vec<WasmItemMeta>,
}

/// A single item's metadata — the WASM equivalent of `ItemMeta`.
#[derive(Debug, Serialize, Deserialize)]
pub struct WasmItemMeta {
    pub id: String,
    pub label: String,
    pub attributes: HashMap<String, String>,
    pub created_epoch_secs: Option<u64>,
    pub modified_epoch_secs: Option<u64>,
}

/// Sent to `search`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SearchRequest {
    pub attributes: HashMap<String, String>,
}

// ── Attributes ───────────────────────────────────────────────────

/// Sent to `get_item_attributes`.
#[derive(Debug, Serialize, Deserialize)]
pub struct ItemIdRequest {
    pub id: String,
}

/// Returned by `get_item_attributes`.
#[derive(Debug, Serialize, Deserialize)]
pub struct ItemAttributesResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    #[serde(default)]
    pub public: HashMap<String, String>,
    #[serde(default)]
    pub secret_names: Vec<String>,
}

// ── Secrets ──────────────────────────────────────────────────────

/// Sent to `get_secret_attr`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SecretAttrRequest {
    pub id: String,
    pub attr: String,
}

/// Returned by `get_secret_attr`.
///
/// Secret bytes are base64-encoded for JSON transport.
#[derive(Serialize, Deserialize)]
pub struct SecretAttrResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    /// Base64-encoded secret bytes.
    #[serde(default)]
    pub value_b64: Option<String>,
}

impl std::fmt::Debug for SecretAttrResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretAttrResponse")
            .field("ok", &self.ok)
            .field("error", &self.error)
            .field("error_kind", &self.error_kind)
            .field("value_b64", &self.value_b64.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

// ── SSH ──────────────────────────────────────────────────────────

/// Returned by `list_ssh_keys`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SshKeyListResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    #[serde(default)]
    pub keys: Vec<WasmSshKeyMeta>,
}

/// A single SSH key's metadata — the WASM equivalent of `SshKeyMeta`.
#[derive(Debug, Serialize, Deserialize)]
pub struct WasmSshKeyMeta {
    pub item_id: String,
    pub item_name: String,
    pub public_key_openssh: Option<String>,
    pub fingerprint: Option<String>,
    pub ssh_hosts: Vec<String>,
    #[serde(default)]
    pub signing_principals: Vec<String>,
    pub ssh_user: Option<String>,
    pub require_confirm: bool,
    pub revision_date_epoch_secs: Option<u64>,
}

/// Sent to `get_ssh_private_key`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SshPrivateKeyRequest {
    pub item_id: String,
}

/// Returned by `get_ssh_private_key`.
#[derive(Serialize, Deserialize)]
pub struct SshPrivateKeyResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    /// PEM-encoded private key.
    #[serde(default)]
    pub pem: Option<String>,
}

impl std::fmt::Debug for SshPrivateKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshPrivateKeyResponse")
            .field("ok", &self.ok)
            .field("error", &self.error)
            .field("error_kind", &self.error_kind)
            .field("pem", &self.pem.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

// ── FIDO2 / passkeys ─────────────────────────────────────────────

/// Returned by `list_fido2_credentials`.
#[derive(Debug, Serialize, Deserialize)]
pub struct Fido2CredentialListResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    #[serde(default)]
    pub credentials: Vec<WasmFido2CredentialMeta>,
}

/// One FIDO2 credential's metadata — the WASM wire equivalent of
/// `rosec_core::Fido2CredentialMeta`. Discovery/selection data only; key
/// material travels exclusively through `get_fido2_key`.
#[derive(Debug, Serialize, Deserialize)]
pub struct WasmFido2CredentialMeta {
    pub item_id: String,
    /// Base64url (unpadded) raw credential ID bytes.
    pub credential_id: String,
    pub item_name: String,
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: Option<String>,
    /// Base64url (unpadded) user handle bytes.
    #[serde(default)]
    pub user_handle: Option<String>,
    #[serde(default)]
    pub user_name: Option<String>,
    #[serde(default)]
    pub user_display_name: Option<String>,
    /// COSE algorithm: `-7` ES256, `-8` EdDSA, `-257` RS256.
    pub algorithm: i64,
    #[serde(default)]
    pub counter: u32,
    #[serde(default)]
    pub discoverable: bool,
    #[serde(default)]
    pub require_uv: bool,
    #[serde(default)]
    pub revision_date_epoch_secs: Option<u64>,
}

/// Sent to `get_fido2_key`.
#[derive(Debug, Serialize, Deserialize)]
pub struct Fido2KeyRequest {
    pub item_id: String,
    pub credential_id: String,
}

/// Returned by `get_fido2_key`.
#[derive(Serialize, Deserialize)]
pub struct Fido2KeyResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    /// PEM-encoded PKCS#8 private key.
    #[serde(default)]
    pub pem: Option<String>,
}

impl std::fmt::Debug for Fido2KeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fido2KeyResponse")
            .field("ok", &self.ok)
            .field("error", &self.error)
            .field("error_kind", &self.error_kind)
            .field("pem", &self.pem.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

// ── Registration / Auth fields ───────────────────────────────────

/// Returned by `registration_info`.
#[derive(Debug, Serialize, Deserialize)]
pub struct RegistrationInfoResponse {
    pub has_registration: bool,
    #[serde(default)]
    pub instructions: Option<String>,
    #[serde(default)]
    pub fields: Vec<WasmAuthField>,
}

/// Returned by `auth_fields`.
#[derive(Debug, Serialize, Deserialize)]
pub struct AuthFieldsResponse {
    #[serde(default)]
    pub fields: Vec<WasmAuthField>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WasmAuthField {
    pub id: String,
    pub label: String,
    pub placeholder: String,
    pub required: bool,
    pub kind: String, // "text", "password", "secret"
}

// ── Attribute descriptors ────────────────────────────────────────

/// Returned by `attribute_descriptors`.
#[derive(Debug, Serialize, Deserialize)]
pub struct AttributeDescriptorsResponse {
    pub descriptors: Vec<WasmAttributeDescriptor>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WasmAttributeDescriptor {
    pub name: String,
    pub sensitive: bool,
    pub item_types: Vec<String>,
    pub description: String,
}

// ── Capabilities ─────────────────────────────────────────────────

/// Returned by `capabilities`.
#[derive(Debug, Serialize, Deserialize)]
pub struct CapabilitiesResponse {
    pub capabilities: Vec<String>,
}

// ── Readiness probes ─────────────────────────────────────────────

/// Returned by `readiness_probes` — declares what the host should check
/// before attempting stateful calls like `unlock`.
///
/// The host evaluates these probes natively (no WASM execution), respecting
/// the Extism `allowed_hosts` security boundary.
#[derive(Debug, Serialize, Deserialize)]
pub struct ReadinessProbesResponse {
    #[serde(default)]
    pub probes: Vec<ReadinessProbe>,
}

/// A single readiness probe declared by a WASM guest plugin.
///
/// The host evaluates these natively before attempting `unlock`.
/// Each variant carries only the fields relevant to its protocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadinessProbe {
    /// HTTP(S) probe — performs a request and checks the response status.
    Http {
        /// Full URL to probe (e.g. `"https://identity.bitwarden.com/alive"`).
        url: String,
        /// HTTP method (default: `"HEAD"`).
        #[serde(default = "default_probe_http_method")]
        method: String,
        /// Expected HTTP status code (default: 200).
        #[serde(default = "default_probe_expected_status")]
        expected_status: u16,
        /// Probe timeout in seconds (default: 5).
        #[serde(default = "default_probe_timeout")]
        timeout_secs: u32,
    },
    /// TCP probe — attempts a connection to `host:port`.
    Tcp {
        /// Hostname to connect to (e.g. `"vault.bitwarden.com"`).
        host: String,
        port: u16,
        /// Probe timeout in seconds (default: 5).
        #[serde(default = "default_probe_timeout")]
        timeout_secs: u32,
    },
}

fn default_probe_http_method() -> String {
    "HEAD".into()
}

fn default_probe_expected_status() -> u16 {
    200
}

fn default_probe_timeout() -> u32 {
    5
}

// ── Plugin manifest (pre-init discovery) ─────────────────────────

/// Returned by `plugin_manifest` — called before `init` to discover
/// the plugin's kind, name, config requirements, and allowed hosts.
///
/// This enables automatic plugin discovery: the host scans `.wasm`
/// files in known directories, calls `plugin_manifest()` on each,
/// and registers the discovered kinds dynamically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    /// The provider kind string (e.g. `"bitwarden-pm"`).
    pub kind: String,
    /// Human-readable plugin name (e.g. `"Bitwarden Password Manager"`).
    pub name: String,
    /// Short description shown in `rosec provider kinds`.
    pub description: String,
    /// HTTP hosts the plugin needs access to (defaults).
    /// Users can override via config.
    #[serde(default)]
    pub default_allowed_hosts: Vec<String>,
    /// Config options the plugin requires.
    #[serde(default)]
    pub required_options: Vec<PluginOptionDescriptor>,
    /// Config options the plugin accepts but doesn't require.
    #[serde(default)]
    pub optional_options: Vec<PluginOptionDescriptor>,
    /// Which required option key to hash for auto-generating provider IDs.
    /// e.g. `"email"` for bitwarden-pm.  If `None`, falls back to the kind.
    #[serde(default)]
    pub id_derivation_key: Option<String>,
}

/// Describes a single config option a plugin accepts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginOptionDescriptor {
    /// Option key (e.g. `"email"`, `"region"`).
    pub key: String,
    /// Human-readable description for prompts.
    pub description: String,
    /// Input kind: `"text"`, `"password"`, or `"secret"`.
    #[serde(default = "default_option_kind")]
    pub kind: String,
}

fn default_option_kind() -> String {
    "text".into()
}

// ── Offline cache ────────────────────────────────────────────────

/// Returned by `export_cache` — the guest serialises its current in-memory
/// state into an opaque blob.  The host wraps this in an additional
/// encryption layer before persisting to disk.
#[derive(Serialize, Deserialize)]
pub struct ExportCacheResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    /// Opaque cache blob, base64-encoded.
    #[serde(default)]
    pub blob_b64: Option<zeroize::Zeroizing<String>>,
}

/// Sent to `restore_cache` — the host unwrapped the cache file and passes
/// the inner blob back to the guest to restore its in-memory state.
#[derive(Serialize, Deserialize)]
pub struct RestoreCacheRequest {
    /// The same opaque blob that was returned by `export_cache`, base64.
    pub blob_b64: zeroize::Zeroizing<String>,
}

// ── Error classification ─────────────────────────────────────────

/// Allows the guest to communicate structured error kinds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Locked,
    NotFound,
    NotSupported,
    Unavailable,
    AlreadyExists,
    InvalidInput,
    RegistrationRequired,
    AuthFailed,
    TwoFactorRequired,
    Other,
}

// ── Real-time notifications ─────────────────────────────────────

/// Response from `get_notification_config`.
#[derive(Debug, Serialize, Deserialize)]
pub struct NotificationConfigResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<ErrorKind>,
    #[serde(default)]
    pub subscription: Option<WebSocketSubscription>,
}

/// WebSocket connection details for the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebSocketSubscription {
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub handshake_message: Option<String>,
}

/// A raw WebSocket frame passed to `parse_notification`.
#[derive(Debug, Serialize, Deserialize)]
pub struct NotificationFrame {
    pub text: String,
}

/// Guest's interpretation of a notification frame.
#[derive(Debug, Serialize, Deserialize)]
pub struct NotificationAction {
    pub action: NotificationActionKind,
}

/// Actions the host takes in response to a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationActionKind {
    Sync,
    Lock,
    Ignore,
}

/// Optional guest policy for its separate authentication cache. Zero disables it.
/// The host caps this at 30 days; provider-specific options stay in the guest.
#[derive(Debug, Serialize, Deserialize)]
pub struct AuthCachePolicy {
    pub max_age_secs: u64,
}

/// Authentication state only, never offline vault contents. None requests deletion.
/// No Debug implementation: this response contains a credential.
#[derive(Serialize, Deserialize)]
pub struct ExportAuthStateResponse {
    pub state_b64: Option<zeroize::Zeroizing<String>>,
    pub expires_at_epoch_secs: Option<u64>,
}
