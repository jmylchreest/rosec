use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{
    AutoLockOverride, AutoLockPolicy, DedupStrategy, DedupTimeFallback, WasmPreference,
    WasmTrustedKey, WasmVerify,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub service: ServiceConfig,
    #[serde(default)]
    pub autolock: AutoLockPolicy,
    #[serde(default)]
    pub prompt: PromptConfig,
    #[serde(default)]
    pub sandbox: SandboxConfig,
    #[serde(default)]
    pub provider: Vec<ProviderEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collection: Vec<CollectionConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all_collection_aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all_collection_label: Option<String>,
}

pub const ALL_COLLECTION_ID: &str = "all";

/// A Secret Service view over one or more providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionConfig {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub providers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

/// Collection IDs and aliases form individual D-Bus path components.
pub fn valid_collection_component(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Resolve the write destination for each collection against provider capabilities.
pub fn resolve_collections(
    collections: &[CollectionConfig],
    all_aliases: &[String],
    mut writable: impl FnMut(&str) -> Option<bool>,
) -> anyhow::Result<Vec<Option<String>>> {
    use std::collections::HashSet;

    let mut ids = HashSet::new();
    let mut aliases = HashSet::new();
    for alias in all_aliases {
        anyhow::ensure!(
            alias != ALL_COLLECTION_ID
                && valid_collection_component(alias)
                && aliases.insert(alias),
            "invalid, reserved or duplicate collection alias '{alias}'"
        );
    }
    collections
        .iter()
        .map(|collection| {
            let id = &collection.id;
            anyhow::ensure!(
                id != ALL_COLLECTION_ID && valid_collection_component(id) && ids.insert(id),
                "invalid, reserved or duplicate collection ID '{id}'"
            );
            for alias in &collection.aliases {
                anyhow::ensure!(
                    alias != ALL_COLLECTION_ID
                        && valid_collection_component(alias)
                        && aliases.insert(alias),
                    "invalid, reserved or duplicate collection alias '{alias}'"
                );
            }
            anyhow::ensure!(
                !collection.providers.is_empty(),
                "collection '{id}' needs at least one provider"
            );
            let mut members = HashSet::new();
            let mut writers = Vec::new();
            for provider in &collection.providers {
                anyhow::ensure!(
                    members.insert(provider),
                    "collection '{id}' repeats provider '{provider}'"
                );
                match writable(provider) {
                    Some(true) => writers.push(provider),
                    Some(false) => {}
                    None => anyhow::bail!(
                        "collection '{id}' references unavailable provider '{provider}'"
                    ),
                }
            }
            if let Some(writer) = &collection.write_provider {
                anyhow::ensure!(
                    writers.contains(&writer),
                    "collection '{id}' write provider '{writer}' must be a write-capable member"
                );
                return Ok(Some(writer.clone()));
            }
            anyhow::ensure!(
                writers.len() <= 1,
                "collection '{id}' has multiple writable providers; select a write_provider"
            );
            Ok(writers.first().map(|id| (*id).clone()))
        })
        .collect()
}

/// Daemon-side controls for kernel-level sandboxing (Landlock). Read at
/// startup; the daemon propagates the resolved decisions into spawned
/// subprocesses' environment via `ROSEC_DISABLE_LANDLOCK` /
/// `ROSEC_LANDLOCK_RO_PATHS`. The env vars are subprocess-only — the
/// daemon never reads them itself, since a long-running service is more
/// abuse-prone via env than via config.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// Enable kernel-level Landlock confinement. Defaults to `true`.
    /// Set to `false` to opt out — useful when debugging missing-path
    /// errors on a non-standard distro layout.
    #[serde(default = "default_true")]
    pub landlock_enabled: bool,

    /// Additional read-only paths to add to every Landlock ruleset
    /// (daemon-side WASM workers and spawned subprocesses). Use for
    /// non-standard install prefixes (`/opt/...`) or chrooted setups.
    /// `/nix/store` is auto-detected and does not need to be listed.
    #[serde(default)]
    pub extra_ro_paths: Vec<String>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            landlock_enabled: true,
            extra_ro_paths: Vec::new(),
        }
    }
}

/// Which providers may receive a password during PAM login or screen unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PamAllowedProviders {
    /// Disable PAM auto-unlock.
    #[serde(alias = "false")]
    None,
    /// Only restore snapshots with an explicit login-password enrollment (default).
    #[default]
    #[serde(alias = "enrolled")]
    EnrolledOnly,
    /// Also try unenrolled vaults that can check the password locally.
    Local,
    /// Also try unenrolled remote providers, which may use the Linux password online.
    Remote,
    /// Try enrolled snapshots and both local and remote password authentication.
    #[serde(alias = "true")]
    All,
}

fn deserialize_pam_allowed_providers<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<PamAllowedProviders, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Named(PamAllowedProviders),
        Boolean(bool),
    }
    Ok(match Value::deserialize(deserializer)? {
        Value::Named(mode) => mode,
        Value::Boolean(true) => PamAllowedProviders::All,
        Value::Boolean(false) => PamAllowedProviders::None,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    #[serde(default = "default_dedup_strategy")]
    pub dedup_strategy: DedupStrategy,
    #[serde(default = "default_dedup_time_fallback")]
    pub dedup_time_fallback: DedupTimeFallback,
    #[serde(default)]
    pub refresh_interval_secs: Option<u64>,
    /// PAM provider selection. TOML booleans false and true select none and all.
    #[serde(default, deserialize_with = "deserialize_pam_allowed_providers")]
    pub pam_allowed_providers: PamAllowedProviders,
    /// Provider ID for write operations (create_item, update_item, delete_item).
    /// If not set, defaults to the first provider that supports writes.
    #[serde(default)]
    pub write_provider: Option<String>,

    /// When the same WASM provider kind is found in both the system
    /// (`/usr/lib/rosec/providers/`) and user (`$XDG_DATA_HOME/rosec/providers/`)
    /// directories, controls which copy is preferred.
    ///
    /// - `"user"` (default) — user-local copy always wins
    /// - `"system"` — system copy always wins
    /// - `"newest"` — compare `version` fields from each plugin's manifest;
    ///   the higher semver wins.  Ties (or missing versions) fall back to `"user"`.
    #[serde(default)]
    pub wasm_prefer: WasmPreference,
    /// Controls signature verification of WASM provider plugins.
    ///
    /// - `"required"` (default) — require embedded package hashes or a valid `.wasm.minisig`
    /// - `"disabled"` — skip all verification (local development only)
    #[serde(default)]
    pub wasm_verify: WasmVerify,

    /// Additional trust anchors for WASM plugin signatures, consulted after
    /// the release keys embedded in the binary.  See [`WasmTrustedKey`] for
    /// the trust model and TOML shape (`[[service.wasm_trusted_key]]`).
    #[serde(default)]
    pub wasm_trusted_key: Vec<WasmTrustedKey>,

    /// Enable the SSH FUSE virtual filesystem at `$XDG_RUNTIME_DIR/rosec/ssh/`.
    ///
    /// When `true` (the default), rosecd mounts a read-only FUSE filesystem
    /// that exposes SSH public keys and config snippets.  Set to `false` to
    /// disable the mount entirely.
    #[serde(default = "default_true")]
    pub ssh_fuse: bool,

    /// Enable the TOTP FUSE virtual filesystem at `$XDG_RUNTIME_DIR/rosec/totp/`.
    ///
    /// When `true` (the default), rosecd mounts a read-only FUSE filesystem
    /// that exposes generated TOTP codes as virtual files.  Set to `false` to
    /// disable the mount entirely.
    #[serde(default = "default_true")]
    pub totp_fuse: bool,

    /// Enable the FIDO2 virtual authenticator frontend.
    ///
    /// When `true`, rosecd indexes stored passkeys and (with the privileged
    /// `rosec-uhid` broker running) presents a virtual security key that
    /// unmodified browsers can use for WebAuthn. Off by default: it requires
    /// the system broker and is opt-in.
    #[serde(default)]
    pub fido2: bool,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            dedup_strategy: default_dedup_strategy(),
            dedup_time_fallback: default_dedup_time_fallback(),
            refresh_interval_secs: None,
            write_provider: None,
            pam_allowed_providers: PamAllowedProviders::default(),

            wasm_prefer: WasmPreference::default(),
            wasm_verify: WasmVerify::default(),
            wasm_trusted_key: Vec::new(),
            ssh_fuse: true,
            totp_fuse: true,
            fido2: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptConfig {
    #[serde(default = "default_prompt_backend")]
    pub backend: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Format string for the caller identification line shown in prompts.
    /// Supports placeholders: `{name}` (process name), `{pid}` (process ID),
    /// `{path}` (full executable path).  Use `**...**` for bold segments.
    /// Example: `"Requested by **{name}** ({pid})"`
    /// Set to empty string to disable the caller line entirely.
    #[serde(default = "default_info_format")]
    pub info_format: String,
    #[serde(default)]
    pub theme: PromptTheme,
}

fn default_info_format() -> String {
    "Requested by **{name}** ({pid})".to_string()
}

impl Default for PromptConfig {
    fn default() -> Self {
        Self {
            backend: default_prompt_backend(),
            args: Vec::new(),
            info_format: default_info_format(),
            theme: PromptTheme::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptTheme {
    #[serde(default = "default_color_background", alias = "bg")]
    pub background: String,
    #[serde(default = "default_color_foreground", alias = "fg")]
    pub foreground: String,
    #[serde(default = "default_color_border", alias = "bd", alias = "bdr")]
    pub border_color: String,
    #[serde(default = "default_border_width", alias = "bw")]
    pub border_width: u16,
    #[serde(default = "default_font_family", alias = "font")]
    pub font_family: String,
    #[serde(default = "default_label_color", alias = "lc")]
    pub label_color: String,
    #[serde(default = "default_accent_color", alias = "ac")]
    pub accent_color: String,
    #[serde(default, alias = "ybg")]
    pub confirm_background: String,
    #[serde(default, alias = "yt")]
    pub confirm_text: String,
    #[serde(default, alias = "nbg")]
    pub cancel_background: String,
    #[serde(default, alias = "nt")]
    pub cancel_text: String,
    #[serde(default = "default_input_bg", alias = "ibg")]
    pub input_background: String,
    #[serde(default = "default_input_text", alias = "it")]
    pub input_text: String,
    #[serde(default = "default_font_size", alias = "size")]
    pub font_size: u16,
    /// Window corner radius in logical pixels, clamped to 0–64.
    #[serde(
        default = "default_window_radius",
        deserialize_with = "deserialize_prompt_radius",
        alias = "wr"
    )]
    pub window_radius: u16,
    /// Control corner radius in logical pixels, clamped to 0–64.
    #[serde(
        default = "default_control_radius",
        deserialize_with = "deserialize_prompt_radius",
        alias = "cr"
    )]
    pub control_radius: u16,
}

impl Default for PromptTheme {
    fn default() -> Self {
        Self {
            background: default_color_background(),
            foreground: default_color_foreground(),
            border_color: default_color_border(),
            border_width: default_border_width(),
            font_family: default_font_family(),
            label_color: default_label_color(),
            accent_color: default_accent_color(),
            confirm_background: String::new(),
            confirm_text: String::new(),
            cancel_background: String::new(),
            cancel_text: String::new(),
            input_background: default_input_bg(),
            input_text: default_input_text(),
            font_size: default_font_size(),
            window_radius: default_window_radius(),
            control_radius: default_control_radius(),
        }
    }
}

/// Host policy for the provider's encrypted offline vault snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProviderCacheConfig {
    /// Whole days since online confirmation. Zero disables local expiration.
    pub max_age_days: u32,
}

impl ProviderCacheConfig {
    pub const DEFAULT: Self = Self { max_age_days: 10 };

    pub const fn max_age(self) -> Duration {
        Duration::from_secs(self.max_age_days as u64 * 86_400)
    }
}

impl Default for ProviderCacheConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Extism linear-memory budget, expressed in whole MiB in TOML.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32")]
pub struct WasmMemoryLimitMiB(u32);

impl Default for WasmMemoryLimitMiB {
    fn default() -> Self {
        Self(256)
    }
}

impl TryFrom<u32> for WasmMemoryLimitMiB {
    type Error = String;

    fn try_from(mib: u32) -> Result<Self, Self::Error> {
        let max = (usize::MAX >> 20).min(4096) as u32;
        if (1..=max).contains(&mib) {
            Ok(Self(mib))
        } else {
            Err(format!("wasm_memory_limit_mib must be between 1 and {max}"))
        }
    }
}

impl WasmMemoryLimitMiB {
    pub fn mib(self) -> u32 {
        self.0
    }

    pub fn pages(self) -> u32 {
        self.0 * 16 // 64 KiB per WASM page
    }
}

/// A unified provider configuration entry.
///
/// Covers both local vaults (`kind = "local"`) and external providers
/// (`kind = "bitwarden-pm"`, `"bitwarden-sm"`, etc.).
///
/// `Debug` is manually implemented to redact known sensitive option keys
/// (passwords, tokens, secrets) so they don't appear in logs.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProviderEntry {
    /// Unique identifier for this provider.
    pub id: String,

    /// Provider type: `"local"`, `"bitwarden-pm"`, `"bitwarden-sm"`, etc.
    pub kind: String,

    /// Whether this provider is active.
    ///
    /// Disabled providers are skipped during daemon startup and hot-reload.
    /// The field defaults to `true` and is omitted from the config file when
    /// true, keeping the common case clean:
    ///
    /// ```toml
    /// [[provider]]
    /// id      = "bw1"
    /// kind    = "bitwarden-pm"
    /// enabled = false          # temporarily disabled
    /// ```
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Path to the vault file on disk (required for `kind = "local"`).
    ///
    /// Supports `~` expansion.  If relative, resolved relative to
    /// `$XDG_DATA_HOME/rosec/vaults/`.
    #[serde(default)]
    pub path: Option<String>,

    /// Provider-specific options (e.g. `email`, `base_url`, `organization_id`).
    ///
    /// Not used by `kind = "local"` providers.
    #[serde(default)]
    pub options: HashMap<String, serde_json::Value>,

    /// Override the plugin policy's network allow-list entirely.
    ///
    /// When set, the effective allow-list is `allowed_hosts ∪ additional_hosts`
    /// — the plugin's bundled `policy.toml` is ignored for network. Use this
    /// to lock a plugin down to specific endpoints (e.g. a single regional
    /// API) tighter than the policy default. rosecd logs a `warn!` at startup
    /// when this field is set, so the override is auditable.
    ///
    /// When `None`, the policy's `[network] allowed_hosts` applies.
    #[serde(default)]
    pub allowed_hosts: Option<Vec<String>>,

    /// Override the provider policy's guest linear-memory budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_memory_limit_mib: Option<WasmMemoryLimitMiB>,

    /// Additional network hosts added on top of the effective allow-list.
    ///
    /// Always extends the active set (whether sourced from the policy or from
    /// `allowed_hosts` above). Use this to add a corporate proxy, a redirect
    /// target after a domain change, or a regional endpoint the plugin's
    /// bundled policy didn't anticipate. rosecd logs at `info!` listing the
    /// added hosts.
    #[serde(default)]
    pub additional_hosts: Vec<String>,

    /// Ordered list of glob patterns selecting which sensitive attribute(s) to
    /// return as the "secret" for standard Secret Service `GetSecret` calls.
    ///
    /// The service iterates these patterns in order and returns the first
    /// sensitive attribute whose name matches.  Examples:
    ///
    /// ```toml
    /// return_attr = ["password", "totp", "number", "private_key", "notes"]
    /// ```
    ///
    /// If `None`, a sensible default is used:
    /// `["password", "number", "private_key", "notes"]`.
    #[serde(default)]
    pub return_attr: Option<Vec<String>>,

    /// Glob patterns controlling which attributes are used for item matching
    /// and search filtering.
    ///
    /// Reserved for future use.  When implemented, only attributes whose names
    /// match at least one pattern will participate in `SearchItems` filtering.
    #[serde(default)]
    pub match_attr: Option<Vec<String>>,

    /// Optional collection label stamped onto every item from this provider as
    /// the `"collection"` attribute.
    ///
    /// Useful for grouping items across multiple providers in a multi-provider
    /// setup (e.g. `collection = "work"` on a work SM org and a work PM vault).
    /// Clients can then filter with `rosec search collection=work`.
    ///
    /// ```toml
    /// [[provider]]
    /// id         = "work-sm"
    /// kind       = "bitwarden-sm"
    /// collection = "work"
    /// ```
    #[serde(default)]
    pub collection: Option<String>,

    /// Per-provider autolock overrides.  Fields not set here inherit from the
    /// global `[autolock]` section.
    #[serde(default)]
    pub autolock: Option<AutoLockOverride>,

    /// Multiplier applied to `refresh_interval_secs` when this provider is
    /// operating from its offline cache.
    ///
    /// While a provider is in cached mode (i.e. it was unlocked from its
    /// offline cache or a sync has failed), the background sync loop polls
    /// readiness probes at `refresh_interval_secs × cache_sync_modifier`
    /// instead of the full interval.  This allows faster recovery once
    /// network connectivity is restored.
    ///
    /// - **< 1.0** — check *more* frequently than normal (e.g. `0.2` with a
    ///   60 s base interval → probe every 12 s)
    /// - **= 1.0** — same rate as normal sync
    /// - **> 1.0** — check *less* frequently (deliberate back-off)
    ///
    /// Clamped to `(0.0, 5.0]`.  Defaults to `0.2`.
    ///
    /// ```toml
    /// [[provider]]
    /// id                  = "bw1"
    /// kind                = "bitwarden-pm"
    /// cache_sync_modifier = 0.1   # probe every 6 s (10× faster)
    /// ```
    #[serde(default)]
    pub cache_sync_modifier: Option<f64>,

    /// Whether to use the provider's offline cache for fallback unlock when
    /// the remote service is unreachable.
    ///
    /// This is the **host-side gate** for offline caching.  The provider
    /// (WASM guest) declares `Capability::OfflineCache` to signal that it
    /// *supports* caching, but actual caching only happens when this config
    /// field is also `true`.  Set to `false` to disable caching for a
    /// provider even if it supports it — e.g. for high-security environments
    /// where stale secrets are unacceptable. For managed offline snapshots,
    /// disabling the cache revokes the Linux login-password enrollment and
    /// removes the snapshot. Re-enabling requires a fresh online enrollment.
    ///
    /// Defaults to true except for Bitwarden Secrets Manager.
    ///
    /// ```toml
    /// [[provider]]
    /// id            = "bw1"
    /// kind          = "bitwarden-pm"
    /// offline_cache = false   # never fall back to cached secrets
    /// ```
    #[serde(default, skip_serializing_if = "Option::is_none")]
    offline_cache: Option<bool>,

    /// Age policy applied when restoring this provider's offline vault.
    #[serde(default)]
    pub cache: ProviderCacheConfig,

    /// TLS certificate verification mode for guest HTTP requests.
    ///
    /// - `"bundled"` (default) — use Mozilla's bundled root certificates.
    /// - `"system"` — use the OS trust store, allowing self-signed certs
    ///   or private CAs that are installed on the host.
    ///
    /// `"disabled"` is **not** valid here — use `tls_mode_probe` for that.
    ///
    /// ```toml
    /// [[provider]]
    /// id       = "bw1"
    /// kind     = "bitwarden-pm"
    /// tls_mode = "system"
    /// ```
    #[serde(
        default = "default_tls_mode_bundled",
        deserialize_with = "deserialize_tls_mode_no_disabled"
    )]
    pub tls_mode: TlsMode,

    /// TLS certificate verification mode for readiness probes.
    ///
    /// When not set, inherits from `tls_mode`.  Accepts all three modes:
    ///
    /// - `"bundled"` — use Mozilla's bundled root certificates.
    /// - `"system"` — use the OS trust store.
    /// - `"disabled"` — skip TLS verification entirely.
    ///
    /// ```toml
    /// [[provider]]
    /// id              = "bw1"
    /// kind            = "bitwarden-pm"
    /// tls_mode_probe  = "disabled"
    /// ```
    #[serde(default)]
    pub tls_mode_probe: Option<TlsMode>,

    /// Maximum time (in seconds) to wait for this provider's unlock to
    /// complete during the parallel multi-provider unlock flow.
    ///
    /// If the provider's readiness probes + authentication exceed this
    /// duration, the attempt is cancelled and reported as a timeout.  The
    /// remaining providers are not blocked.
    ///
    /// Defaults to `30`.  Set higher for providers with slow APIs or
    /// high-latency networks.
    ///
    /// ```toml
    /// [[provider]]
    /// id                  = "bw1"
    /// kind                = "bitwarden-pm"
    /// unlock_timeout_secs = 60
    /// ```
    #[serde(default = "default_unlock_timeout_secs")]
    pub unlock_timeout_secs: u64,
}

fn default_unlock_timeout_secs() -> u64 {
    30
}

fn default_true() -> bool {
    true
}

fn default_tls_mode_bundled() -> TlsMode {
    TlsMode::Bundled
}

/// TLS certificate verification mode for provider HTTP connections.
///
/// Controls which root certificates are trusted when making HTTPS requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Use Mozilla's bundled root certificates (webpki-roots).
    /// This is the default for `tls_mode` — only publicly-trusted CAs are
    /// accepted, matching the behaviour of most Rust HTTP clients.
    Bundled,
    /// Use the operating system's certificate trust store.
    /// Allows connections to servers using self-signed certificates or
    /// certificates signed by a private CA, provided the CA is installed
    /// in the system trust store (e.g. via `update-ca-certificates`).
    System,
    /// Disable TLS verification entirely.
    /// Available only as an explicit `tls_mode_probe` override. When the
    /// override is absent, probes inherit `tls_mode` (default `bundled`).
    Disabled,
}

fn deserialize_tls_mode_no_disabled<'de, D>(deserializer: D) -> Result<TlsMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mode = TlsMode::deserialize(deserializer)?;
    if mode == TlsMode::Disabled {
        return Err(serde::de::Error::custom(
            "tls_mode = \"disabled\" is only valid for tls_mode_probe; \
             use \"bundled\" or \"system\" for tls_mode",
        ));
    }
    Ok(mode)
}

/// Option keys whose values must never appear in logs or debug output.
const SENSITIVE_OPTION_KEYS: &[&str] = &[
    "password",
    "token",
    "access_token",
    "client_secret",
    "api_key",
    "secret",
    "private_key",
    "passphrase",
];

impl std::fmt::Debug for ProviderEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted: HashMap<&str, &str> = self
            .options
            .keys()
            .map(|k| {
                let v = if SENSITIVE_OPTION_KEYS
                    .iter()
                    .any(|s| k.to_lowercase().contains(s))
                {
                    "[redacted]"
                } else {
                    "[present]"
                };
                (k.as_str(), v)
            })
            .collect();
        f.debug_struct("ProviderEntry")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("enabled", &self.enabled)
            .field("path", &self.path)
            .field("options", &redacted)
            .field("wasm_memory_limit_mib", &self.wasm_memory_limit_mib)
            .field("return_attr", &self.return_attr)
            .field("match_attr", &self.match_attr)
            .field("offline_cache", &self.offline_cache_enabled())
            .field("cache", &self.cache)
            .field("tls_mode", &self.tls_mode)
            .field("tls_mode_probe", &self.tls_mode_probe)
            .field("unlock_timeout_secs", &self.unlock_timeout_secs)
            .finish()
    }
}

/// Default modifier applied when [`ProviderEntry::cache_sync_modifier`] is
/// not set.  At 0.2, a 60 s base interval becomes 12 s while cached.
const DEFAULT_CACHE_SYNC_MODIFIER: f64 = 0.2;

impl ProviderEntry {
    /// Resolve the offline cache policy even when reading a single provider entry.
    pub fn offline_cache_enabled(&self) -> bool {
        self.offline_cache.unwrap_or(self.kind != "bitwarden-sm")
    }

    /// Include the resolved cache policy when comparing or fingerprinting entries.
    pub fn effective_settings(&self) -> serde_json::Result<serde_json::Value> {
        let mut settings = serde_json::to_value(self)?;
        settings["offline_cache"] = self.offline_cache_enabled().into();
        Ok(settings)
    }

    /// Effective cached-mode sync modifier, clamped to `(0.0, 5.0]`.
    ///
    /// Returns [`DEFAULT_CACHE_SYNC_MODIFIER`] when the field is `None`.
    pub fn effective_cache_sync_modifier(&self) -> f64 {
        let raw = self
            .cache_sync_modifier
            .unwrap_or(DEFAULT_CACHE_SYNC_MODIFIER);
        raw.clamp(f64::MIN_POSITIVE, 5.0)
    }
}

/// Resolve a `kind = "local"` vault path the way rosecd loads it: `~` is
/// expanded against `$HOME`, then relative paths are resolved against
/// `$XDG_DATA_HOME/rosec/vaults/`.
///
/// Shared between the daemon (provider construction) and the CLI
/// (`provider add`/`attach` conflict checks) so both agree on which file a
/// config entry denotes.
pub fn resolve_vault_path(raw: &str) -> PathBuf {
    let expanded = if let Some(stripped) = raw.strip_prefix("~/") {
        match std::env::var_os("HOME") {
            Some(home) => PathBuf::from(home).join(stripped),
            None => PathBuf::from(raw),
        }
    } else {
        PathBuf::from(raw)
    };

    if expanded.is_relative() {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("rosec/vaults")
            .join(expanded)
    } else {
        expanded
    }
}

/// Stable identity of a vault path for duplicate detection: the canonicalized
/// path when the file exists (collapsing symlinks and `..`), the resolved
/// path otherwise (a vault that hasn't been created yet can still conflict
/// by spelling).
pub fn vault_path_identity(raw: &str) -> PathBuf {
    let resolved = resolve_vault_path(raw);
    std::fs::canonicalize(&resolved).unwrap_or(resolved)
}

/// Reject configs where two enabled `kind = "local"` providers resolve to the
/// same vault file.  Vault writes are atomic-rename with no file locking, so
/// two live instances on one file silently overwrite each other's saves.
///
/// Disabled entries are exempt on purpose: a handover between two entries
/// sharing a path can be staged with `enabled = false` and completed by
/// flipping both flags in one edit (hot-reload removes the old instance
/// before adding the new one).
pub fn check_local_vault_path_conflicts(cfg: &Config) -> Result<(), String> {
    let mut seen: HashMap<PathBuf, &str> = HashMap::new();
    for entry in cfg
        .provider
        .iter()
        .filter(|e| e.enabled && e.kind == "local")
    {
        let identity = vault_path_identity(entry.path.as_deref().unwrap_or(""));
        if let Some(first) = seen.insert(identity.clone(), &entry.id) {
            return Err(format!(
                "providers '{first}' and '{}' both point at vault file {} — \
                 concurrent writes would silently overwrite each other",
                entry.id,
                identity.display()
            ));
        }
    }
    Ok(())
}

impl Default for AutoLockPolicy {
    fn default() -> Self {
        Self {
            on_logout: true,
            on_session_lock: false,
            idle_timeout_minutes: None,
            max_unlocked_minutes: None,
        }
    }
}

fn default_dedup_strategy() -> DedupStrategy {
    DedupStrategy::Newest
}

fn default_dedup_time_fallback() -> DedupTimeFallback {
    DedupTimeFallback::Created
}

fn default_prompt_backend() -> String {
    "builtin".to_string()
}

fn default_color_background() -> String {
    "#1e1e2eff".to_string()
}

fn default_color_foreground() -> String {
    "#cdd6f4ff".to_string()
}

fn default_color_border() -> String {
    "#89b4faff".to_string()
}

fn default_border_width() -> u16 {
    2
}

fn default_font_family() -> String {
    "monospace".to_string()
}

fn default_font_size() -> u16 {
    14
}

fn default_window_radius() -> u16 {
    8
}

fn default_control_radius() -> u16 {
    6
}

fn deserialize_prompt_radius<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let radius = i64::deserialize(deserializer)?;
    Ok(radius.clamp(0, 64) as u16)
}

fn default_label_color() -> String {
    "#a6adc8ff".to_string()
}

fn default_accent_color() -> String {
    "#7aa2f7ff".to_string()
}

fn default_input_bg() -> String {
    "#181825ff".to_string()
}

fn default_input_text() -> String {
    "#cdd6f4ff".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pam_policy_defaults_and_aliases() {
        use PamAllowedProviders::*;
        for (settings, expected) in [
            ("", EnrolledOnly),
            ("pam_allowed_providers = 'enrolled'", EnrolledOnly),
            ("pam_allowed_providers = 'local'", Local),
            ("pam_allowed_providers = 'remote'", Remote),
            ("pam_allowed_providers = true", All),
            ("pam_allowed_providers = false", None),
        ] {
            let cfg: Config = toml::from_str(&format!("[service]\n{settings}")).unwrap();
            assert_eq!(cfg.service.pam_allowed_providers, expected);
            let serialized = toml::to_string(&cfg).unwrap();
            let restored: Config = toml::from_str(&serialized).unwrap();
            assert_eq!(restored.service.pam_allowed_providers, expected);
        }
        assert!(toml::from_str::<Config>("[service]\npam_allowed_providers = 'typo'").is_err());
    }

    #[test]
    fn all_is_reserved_for_the_builtin_collection() {
        for (id, aliases, all_aliases) in [
            ("all", vec![], vec![]),
            ("work", vec!["all".to_owned()], vec![]),
            ("work", vec![], vec!["all".to_owned()]),
        ] {
            let collection = CollectionConfig {
                label: None,
                id: id.into(),
                providers: vec!["vault".into()],
                write_provider: None,
                aliases,
            };
            let error =
                resolve_collections(&[collection], &all_aliases, |_| Some(true)).unwrap_err();
            assert!(error.to_string().contains("reserved"));
        }
    }

    #[test]
    fn empty_toml_gives_defaults() {
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.service.dedup_strategy, DedupStrategy::Newest);
        assert_eq!(cfg.service.dedup_time_fallback, DedupTimeFallback::Created);
        assert!(cfg.service.refresh_interval_secs.is_none());
        assert_eq!(cfg.prompt.backend, "builtin");
        assert!(cfg.prompt.args.is_empty());
        assert!(cfg.provider.is_empty());
        assert!(cfg.autolock.on_logout);
        assert!(!cfg.autolock.on_session_lock);
        assert!(cfg.autolock.idle_timeout_minutes.is_none());
        assert!(cfg.autolock.max_unlocked_minutes.is_none());
    }

    #[test]
    fn parse_wasm_trusted_keys() {
        let toml_str = r#"
            [[service.wasm_trusted_key]]
            key   = "RWQFfHlWo/V+kQjsdj4NAqu3g7meVLCmMsq3CPs1ty/TepHCmhcvYzR0"
            name  = "acme-corp"
            kinds = ["acme-vault"]

            [[service.wasm_trusted_key]]
            key  = "RWRHPxDw3cL838WPvXP4ZKRubTHQHMurdTkGOwlwdC/44MfYIcgUFsZF"
            name = "unscoped-partner"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.service.wasm_trusted_key.len(), 2);
        assert_eq!(cfg.service.wasm_trusted_key[0].name, "acme-corp");
        assert_eq!(cfg.service.wasm_trusted_key[0].kinds, vec!["acme-vault"]);
        assert!(cfg.service.wasm_trusted_key[1].kinds.is_empty());
    }

    #[test]
    fn wasm_trusted_keys_default_empty() {
        let cfg: Config = toml::from_str("").unwrap();
        assert!(cfg.service.wasm_trusted_key.is_empty());
    }

    #[test]
    fn parse_service_section() {
        let toml_str = r#"
            [service]
            dedup_strategy = "priority"
            dedup_time_fallback = "none"
            refresh_interval_secs = 120
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.service.dedup_strategy, DedupStrategy::Priority);
        assert_eq!(cfg.service.dedup_time_fallback, DedupTimeFallback::None);
        assert_eq!(cfg.service.refresh_interval_secs, Some(120));
    }

    #[test]
    fn parse_bitwarden_provider_entries() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"

            [provider.options]
            email = "test@example.com"
            base_url = "https://vault.example.com"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.provider.len(), 1);
        assert_eq!(cfg.provider[0].id, "bw1");
        assert_eq!(cfg.provider[0].kind, "bitwarden-pm");
        assert_eq!(
            cfg.provider[0]
                .options
                .get("email")
                .and_then(|v| v.as_str()),
            Some("test@example.com")
        );
        assert_eq!(
            cfg.provider[0]
                .options
                .get("base_url")
                .and_then(|v| v.as_str()),
            Some("https://vault.example.com")
        );
    }

    #[test]
    fn parse_prompt_theme_defaults() {
        let cfg: Config = toml::from_str("").unwrap();
        let theme = &cfg.prompt.theme;
        assert_eq!(theme.background, "#1e1e2eff");
        assert_eq!(theme.foreground, "#cdd6f4ff");
        assert_eq!(theme.border_color, "#89b4faff");
        assert_eq!(theme.border_width, 2);
        assert_eq!(theme.font_family, "monospace");
        assert_eq!(theme.font_size, 14);
        assert_eq!(theme.window_radius, 8);
        assert_eq!(theme.control_radius, 6);
        assert_eq!(theme.input_background, "#181825ff");
        assert_eq!(theme.input_text, "#cdd6f4ff");
        // Confirm/cancel default to empty (meaning "use accent/fg")
        assert!(theme.confirm_background.is_empty());
        assert!(theme.confirm_text.is_empty());
        assert!(theme.cancel_background.is_empty());
        assert!(theme.cancel_text.is_empty());
    }

    #[test]
    fn parse_prompt_theme_overrides() {
        let toml_str = r##"
            [prompt.theme]
            background = "#000000ff"
            font_size = 20
            border_width = 4
            window_radius = -1
            control_radius = 80
        "##;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        let theme = &cfg.prompt.theme;
        assert_eq!(theme.background, "#000000ff");
        assert_eq!(theme.font_size, 20);
        assert_eq!(theme.border_width, 4);
        assert_eq!(theme.window_radius, 0);
        assert_eq!(theme.control_radius, 64);
        // Other fields keep defaults
        assert_eq!(theme.foreground, "#cdd6f4ff");
    }

    #[test]
    fn parse_prompt_theme_aliases() {
        let toml_str = r##"
            [prompt.theme]
            bg = "#111111ff"
            fg = "#eeeeeeff"
            bw = 5
            size = 18
            wr = 12
            cr = 10
        "##;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        let theme = &cfg.prompt.theme;
        assert_eq!(theme.background, "#111111ff");
        assert_eq!(theme.foreground, "#eeeeeeff");
        assert_eq!(theme.border_width, 5);
        assert_eq!(theme.font_size, 18);
        assert_eq!(theme.window_radius, 12);
        assert_eq!(theme.control_radius, 10);
    }

    #[test]
    fn config_roundtrip_serialize() {
        let cfg = Config::default();
        let serialized = toml::to_string(&cfg).unwrap();
        let deserialized: Config = toml::from_str(&serialized).unwrap();
        assert_eq!(
            deserialized.service.dedup_strategy,
            cfg.service.dedup_strategy
        );
        assert_eq!(deserialized.prompt.backend, cfg.prompt.backend);
        assert_eq!(
            deserialized.prompt.theme.font_size,
            cfg.prompt.theme.font_size
        );
        assert_eq!(
            deserialized.prompt.theme.window_radius,
            cfg.prompt.theme.window_radius
        );
        assert_eq!(
            deserialized.prompt.theme.control_radius,
            cfg.prompt.theme.control_radius
        );
    }

    #[test]
    fn multiple_providers() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"

            [[provider]]
            id = "bw2"
            kind = "bitwarden-pm"

            [provider.options]
            email = "other@example.com"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.provider.len(), 2);
        assert_eq!(cfg.provider[0].id, "bw1");
        assert_eq!(cfg.provider[1].id, "bw2");
    }

    #[test]
    fn parse_bitwarden_sm_provider_entry() {
        let toml_str = r#"
            [[provider]]
            id = "my-sm"
            kind = "bitwarden-sm"

            [provider.options]
            access_token    = "0.uuid.secret:key"
            organization_id = "00000000-0000-0000-0000-000000000000"
            server_url      = "https://vault.example.com"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.provider.len(), 1);
        let entry = &cfg.provider[0];
        assert_eq!(entry.id, "my-sm");
        assert_eq!(entry.kind, "bitwarden-sm");
        assert_eq!(
            entry.options.get("access_token").and_then(|v| v.as_str()),
            Some("0.uuid.secret:key")
        );
        assert_eq!(
            entry
                .options
                .get("organization_id")
                .and_then(|v| v.as_str()),
            Some("00000000-0000-0000-0000-000000000000")
        );
        assert_eq!(
            entry.options.get("server_url").and_then(|v| v.as_str()),
            Some("https://vault.example.com")
        );
        // Confirm that Debug output redacts access_token
        let debug = format!("{entry:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("0.uuid.secret:key"));
    }

    #[test]
    fn autolock_custom_values() {
        let toml_str = r#"
            [autolock]
            on_logout = false
            on_session_lock = false
            idle_timeout_minutes = 30
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(!cfg.autolock.on_logout);
        assert!(!cfg.autolock.on_session_lock);
        assert_eq!(cfg.autolock.idle_timeout_minutes, Some(30));
        // max_unlocked_minutes not set — depends on Default impl
    }

    #[test]
    fn parse_return_attr_and_match_attr() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"
            return_attr = ["password", "totp", "number", "notes"]
            match_attr = ["username", "uri"]

            [provider.options]
            email = "test@example.com"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        let entry = &cfg.provider[0];
        assert_eq!(
            entry.return_attr.as_deref(),
            Some(&["password", "totp", "number", "notes"][..])
                .map(|s| s.iter().map(|x| x.to_string()).collect::<Vec<_>>())
                .as_deref()
        );
        assert_eq!(
            entry.match_attr.as_deref(),
            Some(&["username", "uri"][..])
                .map(|s| s.iter().map(|x| x.to_string()).collect::<Vec<_>>())
                .as_deref()
        );
    }

    #[test]
    fn return_attr_defaults_to_none() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.provider[0].return_attr.is_none());
        assert!(cfg.provider[0].match_attr.is_none());
    }

    #[test]
    fn parse_local_provider_entries() {
        let toml_str = r#"
            [[provider]]
            id = "personal"
            kind = "local"
            path = "~/.local/share/rosec/vaults/personal.vault"

            [[provider]]
            id = "work"
            kind = "local"
            path = "/mnt/syncthing/work.vault"
            collection = "work"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.provider.len(), 2);
        assert_eq!(cfg.provider[0].id, "personal");
        assert_eq!(cfg.provider[0].kind, "local");
        assert_eq!(
            cfg.provider[0].path.as_deref(),
            Some("~/.local/share/rosec/vaults/personal.vault")
        );
        assert!(cfg.provider[0].collection.is_none());

        assert_eq!(cfg.provider[1].id, "work");
        assert_eq!(cfg.provider[1].kind, "local");
        assert_eq!(
            cfg.provider[1].path.as_deref(),
            Some("/mnt/syncthing/work.vault")
        );
        assert_eq!(cfg.provider[1].collection.as_deref(), Some("work"));
    }

    #[test]
    fn mixed_local_and_external_providers() {
        let toml_str = r#"
            [[provider]]
            id = "local"
            kind = "local"
            path = "~/.local/share/rosec/vaults/local.vault"

            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"

            [provider.options]
            email = "test@example.com"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.provider.len(), 2);
        assert_eq!(cfg.provider[0].id, "local");
        assert_eq!(cfg.provider[0].kind, "local");
        assert_eq!(cfg.provider[1].id, "bw1");
        assert_eq!(cfg.provider[1].kind, "bitwarden-pm");
    }

    #[test]
    fn parse_provider_autolock_override() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"

            [provider.autolock]
            idle_timeout_minutes = 5
            on_session_lock = true
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        let entry = &cfg.provider[0];
        let al = entry.autolock.as_ref().unwrap();
        assert_eq!(al.idle_timeout_minutes, Some(5));
        assert_eq!(al.on_session_lock, Some(true));
        // Unset fields are None (inherit from global)
        assert!(al.on_logout.is_none());
        assert!(al.max_unlocked_minutes.is_none());
    }

    #[test]
    fn parse_local_provider_autolock_override() {
        let toml_str = r#"
            [[provider]]
            id = "work"
            kind = "local"
            path = "/tmp/work.vault"

            [provider.autolock]
            max_unlocked_minutes = 60
            on_logout = false
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        let entry = &cfg.provider[0];
        let al = entry.autolock.as_ref().unwrap();
        assert_eq!(al.max_unlocked_minutes, Some(60));
        assert_eq!(al.on_logout, Some(false));
        assert!(al.on_session_lock.is_none());
        assert!(al.idle_timeout_minutes.is_none());
    }

    #[test]
    fn provider_autolock_defaults_to_none() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.provider[0].autolock.is_none());
    }

    #[test]
    fn local_provider_autolock_defaults_to_none() {
        let toml_str = r#"
            [[provider]]
            id = "local"
            kind = "local"
            path = "/tmp/test.vault"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.provider[0].autolock.is_none());
    }

    #[test]
    fn provider_autolock_zero_disables_via_merge() {
        use crate::AutoLockOverride;

        let toml_str = r#"
            [autolock]
            idle_timeout_minutes = 15
            max_unlocked_minutes = 240

            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"

            [provider.autolock]
            idle_timeout_minutes = 0
            max_unlocked_minutes = 0
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        let global = &cfg.autolock;
        let overrides: &AutoLockOverride = cfg.provider[0].autolock.as_ref().unwrap();
        let merged = global.merge(overrides);
        // 0 in override → None in merged (disabled)
        assert!(merged.idle_timeout_minutes.is_none());
        assert!(merged.max_unlocked_minutes.is_none());
    }

    #[test]
    fn cache_sync_modifier_defaults_to_none() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.provider[0].cache_sync_modifier.is_none());
    }

    #[test]
    fn cache_sync_modifier_parsed_from_toml() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"
            cache_sync_modifier = 0.1
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.provider[0].cache_sync_modifier, Some(0.1));
        assert!((cfg.provider[0].effective_cache_sync_modifier() - 0.1).abs() < f64::EPSILON);
    }

    #[test]
    fn cache_sync_modifier_effective_default() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        // Default is 0.2
        assert!((cfg.provider[0].effective_cache_sync_modifier() - 0.2).abs() < f64::EPSILON);
    }

    #[test]
    fn cache_sync_modifier_clamped_below_zero() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"
            cache_sync_modifier = -0.5
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        // Clamped to f64::MIN_POSITIVE (effectively near-zero but positive)
        let frac = cfg.provider[0].effective_cache_sync_modifier();
        assert!(frac > 0.0);
        assert!(frac <= 1.0);
    }

    #[test]
    fn cache_sync_modifier_clamped_above_five() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"
            cache_sync_modifier = 10.0
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!((cfg.provider[0].effective_cache_sync_modifier() - 5.0).abs() < f64::EPSILON);
    }

    #[test]
    fn provider_cache_age_policy() {
        for (cache, days) in [
            ("", 10),
            ("[provider.cache]", 10),
            ("[provider.cache]\nmax_age_days = 0", 0),
            ("[provider.cache]\nmax_age_days = 2", 2),
            ("[provider.cache]\nmax_age_days = 30", 30),
        ] {
            let source =
                format!("[[provider]]\nid = 'a'\nkind = 'wasm'\noffline_cache = false\n{cache}");
            let cfg: Config = toml::from_str(&source).unwrap();
            assert_eq!(
                cfg.provider[0].cache.max_age(),
                Duration::from_secs(days * 86_400)
            );
            assert!(!cfg.provider[0].offline_cache_enabled());
        }
    }

    #[test]
    fn provider_cache_age_rejects_invalid_values() {
        for value in [
            "-1",
            "2.5",
            "'10'",
            "true",
            "[]",
            "4294967296",
            "213503982334602", // One day beyond what fits in u64 seconds.
        ] {
            let source = format!(
                "[[provider]]\nid = 'a'\nkind = 'wasm'\n[provider.cache]\nmax_age_days = {value}"
            );
            let err = toml::from_str::<Config>(&source).unwrap_err();
            assert!(err.to_string().contains("max_age_days"), "{err}");
        }
    }

    /// Build a minimal `kind = "local"` entry for conflict-check tests.
    fn local_entry(id: &str, path: &str, enabled: bool) -> ProviderEntry {
        let toml_str = format!(
            "[[provider]]\nid = \"{id}\"\nkind = \"local\"\npath = \"{path}\"\nenabled = {enabled}"
        );
        let cfg: Config = toml::from_str(&toml_str).unwrap();
        cfg.provider.into_iter().next().unwrap()
    }

    #[test]
    fn vault_path_conflict_same_absolute_path() {
        let cfg = Config {
            provider: vec![
                local_entry("a", "/tmp/rosec-test-conflict/shared.vault", true),
                local_entry("b", "/tmp/rosec-test-conflict/shared.vault", true),
            ],
            ..Default::default()
        };
        let err = check_local_vault_path_conflicts(&cfg).unwrap_err();
        assert!(
            err.contains("'a'"),
            "error should name first provider: {err}"
        );
        assert!(
            err.contains("'b'"),
            "error should name second provider: {err}"
        );
    }

    #[test]
    fn vault_path_conflict_distinct_paths_ok() {
        let cfg = Config {
            provider: vec![
                local_entry("a", "/tmp/rosec-test-conflict/a.vault", true),
                local_entry("b", "/tmp/rosec-test-conflict/b.vault", true),
            ],
            ..Default::default()
        };
        assert!(check_local_vault_path_conflicts(&cfg).is_ok());
    }

    #[test]
    fn vault_path_conflict_disabled_entry_exempt() {
        // The staged-handover case: same file, but only one entry enabled.
        let cfg = Config {
            provider: vec![
                local_entry("old", "/tmp/rosec-test-conflict/shared.vault", true),
                local_entry("new", "/tmp/rosec-test-conflict/shared.vault", false),
            ],
            ..Default::default()
        };
        assert!(check_local_vault_path_conflicts(&cfg).is_ok());
    }

    #[test]
    fn vault_path_conflict_ignores_non_local_kinds() {
        // External providers may share option values freely; only `local`
        // entries participate in the path check.
        let mut bw = local_entry("bw", "/tmp/rosec-test-conflict/shared.vault", true);
        bw.kind = "bitwarden-pm".to_string();
        let cfg = Config {
            provider: vec![
                local_entry("a", "/tmp/rosec-test-conflict/shared.vault", true),
                bw,
            ],
            ..Default::default()
        };
        assert!(check_local_vault_path_conflicts(&cfg).is_ok());
    }

    #[test]
    fn vault_path_conflict_detected_through_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.vault");
        std::fs::write(&real, b"stub").unwrap();
        let link = dir.path().join("alias.vault");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let cfg = Config {
            provider: vec![
                local_entry("a", real.to_str().unwrap(), true),
                local_entry("b", link.to_str().unwrap(), true),
            ],
            ..Default::default()
        };
        assert!(
            check_local_vault_path_conflicts(&cfg).is_err(),
            "symlinked spellings of one file should conflict"
        );
    }

    #[test]
    fn vault_path_identity_absolute_passthrough() {
        // A nonexistent absolute path resolves to itself (no canonicalize).
        assert_eq!(
            vault_path_identity("/tmp/rosec-test-conflict/nonexistent.vault"),
            PathBuf::from("/tmp/rosec-test-conflict/nonexistent.vault")
        );
    }

    #[test]
    fn cache_sync_modifier_exactly_one() {
        let toml_str = r#"
            [[provider]]
            id = "bw1"
            kind = "bitwarden-pm"
            cache_sync_modifier = 1.0
        "#;
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!((cfg.provider[0].effective_cache_sync_modifier() - 1.0).abs() < f64::EPSILON);
    }
}
