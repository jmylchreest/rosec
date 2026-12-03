//! Plugin policy sidecar — signed declaration of what a WASM provider needs.
//!
//! Each `.wasm` file has a sibling `.policy.toml` that declares the plugin's
//! network allow-list, filesystem preopens, and required user options. The
//! single `.minisig` covers `(wasm_bytes || policy_bytes)` so substitution of
//! either file invalidates the signature.
//!
//! See `docs/developers/wasm-policy-sidecar` for the full design.
//!
//! # Trust model
//!
//! The policy is the **plugin author's claim** about what the plugin needs.
//! The user can extend it (`additional_hosts`) or replace the network section
//! entirely (`allowed_hosts` in their config). The policy text is plain TOML
//! — auditable by `cat`-ing the file before loading the binary.
//!
//! # Template variables
//!
//! Path templates resolve at provider construction:
//!
//! - `$option:KEY` — value of a user-supplied option (must appear in
//!   `[options].required` or `[options].optional`).
//! - `$home` — `$HOME`.
//! - `$xdg_data_home` — `$XDG_DATA_HOME` or `$HOME/.local/share`.
//! - `$xdg_config_home` — `$XDG_CONFIG_HOME` or `$HOME/.config`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Highest schema version this binary understands. Forward-incompatible
/// policies are refused at load time so security policy is never silently
/// downgraded.
pub const MAX_SCHEMA_VERSION: u32 = 1;

/// Parsed `policy.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginPolicy {
    pub schema_version: u32,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub wasm_memory_limit_mib: rosec_core::config::WasmMemoryLimitMiB,
    #[serde(default)]
    pub filesystem: FilesystemPolicy,
    #[serde(default)]
    pub options: OptionsPolicy,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilesystemPolicy {
    #[serde(default)]
    pub preopens: Vec<PreopenSpec>,
    #[serde(default)]
    pub allowed_files: Vec<AllowedFileSpec>,
}

/// A directory pre-opened into the WASI sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreopenSpec {
    /// Resolved against user options (e.g. `$home/.local/share/keyrings`).
    pub host_template: String,
    /// Path inside the WASI guest (e.g. `/keyrings`).
    pub guest_path: String,
    #[serde(default = "default_ro")]
    pub mode: AccessMode,
}

/// A specific file the guest may read via the `host_file` host imports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowedFileSpec {
    pub host_template: String,
    #[serde(default = "default_ro")]
    pub mode: AccessMode,
    /// When `true`, a missing option in the template is silently skipped
    /// rather than rejected. Use for files like `key_file` that supplement
    /// a primary `path`.
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    Ro,
    Rw,
}

const fn default_ro() -> AccessMode {
    AccessMode::Ro
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OptionsPolicy {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub optional: Vec<String>,
    /// Default values for optional options, applied via
    /// [`PluginPolicy::apply_defaults`] before `resolve()` and before
    /// forwarding to the guest. Templates support `$home`, `$xdg_data_home`,
    /// `$xdg_config_home`; `$option:` refs are rejected to avoid dependency
    /// cycles between option resolution.
    ///
    /// Defaults must reference keys declared in `optional` — putting a
    /// default on a `required` key would mean it isn't really required.
    #[serde(default)]
    pub defaults: HashMap<String, String>,
}

/// Errors from policy load / parse / resolve.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("policy file I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("policy file parse: {0}")]
    Parse(#[from] toml::de::Error),
    #[error(
        "policy schema version {got} is newer than this rosec daemon supports (max {max}); upgrade rosec to load this plugin"
    )]
    SchemaVersionTooNew { got: u32, max: u32 },
    #[error("policy declares kind {expected} but plugin manifest reports {actual}")]
    KindMismatch { expected: String, actual: String },
    #[error("provider config is missing required option '{0}' per plugin policy")]
    MissingRequiredOption(String),
    #[error("policy template '{0}' references undeclared option '{1}'")]
    UndeclaredOptionRef(String, String),
    #[error("policy template '{0}' references unknown variable {1}")]
    UnknownTemplateVar(String, String),
    #[error("policy template '{0}' resolved to an empty path")]
    EmptyTemplate(String),
    #[error("[options.defaults] entry '{0}' is not declared in [options].optional")]
    DefaultOnUndeclaredOption(String),
    #[error(
        "[options.defaults] entry '{0}' is also declared required — defaults are only valid for optional options"
    )]
    DefaultOnRequiredOption(String),
}

/// Result of resolving templates against user options. Ready for
/// `WasmProviderConfig` consumption.
#[derive(Debug, Clone, Default)]
pub struct ResolvedPolicy {
    /// `(host_src, guest_dest)` pairs for `Manifest::with_allowed_path`.
    /// `host_src` is prefixed with `ro:` for read-only preopens.
    pub allowed_paths: Vec<(String, PathBuf)>,
    /// Per-file scoped reads via `host_file` host imports.
    pub allowed_files: Vec<PathBuf>,
}

impl PluginPolicy {
    /// Parse from TOML bytes; refuse forward-incompatible schema versions.
    pub fn from_toml_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        let s = std::str::from_utf8(bytes).map_err(|e| {
            PolicyError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        })?;
        let p: Self = toml::from_str(s)?;
        if p.schema_version == 0 || p.schema_version > MAX_SCHEMA_VERSION {
            return Err(PolicyError::SchemaVersionTooNew {
                got: p.schema_version,
                max: MAX_SCHEMA_VERSION,
            });
        }
        Ok(p)
    }

    /// Inject default values from `[options].defaults` for keys the user
    /// hasn't supplied. Call this before [`Self::resolve`] and before
    /// forwarding options to the guest, so both the policy resolver and
    /// the plugin see the defaulted values.
    ///
    /// Default templates may reference `$home`, `$xdg_data_home`, and
    /// `$xdg_config_home`; `$option:` refs are rejected so default
    /// resolution can't form cycles.
    pub fn apply_defaults(
        &self,
        options: &mut HashMap<String, serde_json::Value>,
    ) -> Result<(), PolicyError> {
        // Empty maps fed to `resolve_template` so `$option:` refs are
        // rejected inside default templates (cycle prevention). Allocated
        // once and reused across all defaults.
        let empty_opts = HashMap::new();
        let empty_known = HashSet::new();
        for (key, template) in &self.options.defaults {
            if self.options.required.contains(key) {
                return Err(PolicyError::DefaultOnRequiredOption(key.clone()));
            }
            if !self.options.optional.contains(key) {
                return Err(PolicyError::DefaultOnUndeclaredOption(key.clone()));
            }
            if options.contains_key(key) {
                continue;
            }
            let resolved = resolve_template(template, &empty_opts, &empty_known, false)?;
            options.insert(key.clone(), serde_json::Value::String(resolved));
        }
        Ok(())
    }

    /// Prepare host options before resolving filesystem templates. Enrollment lookup
    /// supplies an existing device ID, while attachment may create one.
    pub fn options_for_provider(
        &self,
        entry: &rosec_core::config::ProviderEntry,
        device_id: impl FnOnce() -> anyhow::Result<Option<String>>,
    ) -> anyhow::Result<HashMap<String, serde_json::Value>> {
        let mut options = guest_options_for_entry(entry);
        if let std::collections::hash_map::Entry::Vacant(device) = options.entry("device_id".into())
            && let Some(id) = device_id()?
        {
            device.insert(serde_json::Value::String(id));
        }
        self.apply_defaults(&mut options)?;
        Ok(options)
    }

    /// A preopened path is visible inside the guest at its mount point.
    pub fn use_guest_paths(&self, options: &mut HashMap<String, serde_json::Value>) {
        for preopen in &self.filesystem.preopens {
            if let Some(key) = single_option_ref(&preopen.host_template) {
                options.insert(
                    key.to_owned(),
                    serde_json::Value::String(preopen.guest_path.clone()),
                );
            }
        }
    }

    /// Resolve filesystem templates against user-supplied options, validating
    /// required options and template references along the way.
    pub fn resolve(
        &self,
        options: &HashMap<String, serde_json::Value>,
    ) -> Result<ResolvedPolicy, PolicyError> {
        for req in &self.options.required {
            if !options.contains_key(req) {
                return Err(PolicyError::MissingRequiredOption(req.clone()));
            }
        }

        let known: HashSet<&str> = self
            .options
            .required
            .iter()
            .chain(self.options.optional.iter())
            .map(String::as_str)
            .collect();

        let mut allowed_paths = Vec::with_capacity(self.filesystem.preopens.len());
        for p in &self.filesystem.preopens {
            let src = resolve_template(&p.host_template, options, &known, false)?;
            if src.is_empty() {
                return Err(PolicyError::EmptyTemplate(p.host_template.clone()));
            }
            let prefix = match p.mode {
                AccessMode::Ro => "ro:",
                AccessMode::Rw => "",
            };
            allowed_paths.push((format!("{prefix}{src}"), PathBuf::from(&p.guest_path)));
        }

        let mut allowed_files = Vec::with_capacity(self.filesystem.allowed_files.len());
        for f in &self.filesystem.allowed_files {
            match resolve_template(&f.host_template, options, &known, f.optional) {
                Ok(path) if path.is_empty() => {
                    if !f.optional {
                        return Err(PolicyError::EmptyTemplate(f.host_template.clone()));
                    }
                }
                Ok(path) => allowed_files.push(PathBuf::from(path)),
                Err(PolicyError::MissingRequiredOption(_)) if f.optional => {}
                Err(e) => return Err(e),
            }
        }

        Ok(ResolvedPolicy {
            allowed_paths,
            allowed_files,
        })
    }

    /// User-supplied options not declared in the policy's `[options]`.
    /// Sorted for deterministic output. Lenient by design: typos and stale
    /// options don't block load — callers decide how to surface them.
    pub fn unknown_options(&self, options: &HashMap<String, serde_json::Value>) -> Vec<String> {
        let known: HashSet<&str> = self
            .options
            .required
            .iter()
            .chain(self.options.optional.iter())
            .map(String::as_str)
            .collect();
        let mut unknown: Vec<String> = options
            .keys()
            .filter(|k| !known.contains(k.as_str()))
            .cloned()
            .collect();
        unknown.sort_unstable();
        unknown
    }

    /// Warn (via `tracing::warn`) about user-supplied options not declared in
    /// the policy. Lenient: typos and stale options don't block load.
    pub fn report_unknown_options(
        &self,
        provider_id: &str,
        options: &HashMap<String, serde_json::Value>,
    ) {
        for key in self.unknown_options(options) {
            tracing::warn!(
                provider = %provider_id,
                kind = %self.kind,
                option = %key,
                "unknown option for plugin kind, ignored (not declared in policy)"
            );
        }
    }
}

/// Option keys whose URL values contribute an auto-derived hostname to the
/// effective allow-list (only when the user hasn't replaced the policy set),
/// so self-hosted servers work without a manual `additional_hosts` override.
pub const URL_HOST_OPTIONS: [&str; 3] = ["base_url", "api_url", "identity_url"];

/// Effective network allow-list for one configured provider, with the
/// provenance of each adjustment so callers (rosecd startup logging,
/// `rosec provider validate`) can surface overrides consistently.
#[derive(Debug, Clone, Default)]
pub struct EffectiveHosts {
    /// Final ordered allow-list handed to the WASM runtime.
    pub hosts: Vec<String>,
    /// `true` when the user's `allowed_hosts` replaced the policy baseline.
    pub replaced: bool,
    /// Hosts auto-derived from URL-valued options ([`URL_HOST_OPTIONS`]).
    pub derived: Vec<String>,
    /// `additional_hosts` entries that extended the set (deduplicated).
    pub added: Vec<String>,
}

/// Compute the effective `allowed_hosts` for a provider entry:
///
/// - policy baseline  ↦  `user_allowed_hosts` replaces it entirely when set
/// - hostnames derived from URL-valued options extend the baseline (skipped
///   when the user replaced the set — an explicit replacement is exact)
/// - `additional_hosts` always extends, deduplicated
pub fn effective_allowed_hosts(
    policy: &PluginPolicy,
    user_allowed_hosts: Option<&[String]>,
    additional_hosts: &[String],
    options: &HashMap<String, serde_json::Value>,
) -> EffectiveHosts {
    let (mut hosts, replaced) = match user_allowed_hosts {
        Some(replacement) => (replacement.to_vec(), true),
        None => (policy.network.allowed_hosts.clone(), false),
    };

    let mut derived = Vec::new();
    if !replaced {
        for key in URL_HOST_OPTIONS {
            if let Some(host) = options
                .get(key)
                .and_then(|v| v.as_str())
                .and_then(extract_host_from_url)
                && !hosts.contains(&host)
            {
                hosts.push(host.clone());
                derived.push(host);
            }
        }
    }

    let mut added = Vec::new();
    for h in additional_hosts {
        if !hosts.contains(h) {
            hosts.push(h.clone());
            added.push(h.clone());
        }
    }

    EffectiveHosts {
        hosts,
        replaced,
        derived,
        added,
    }
}

/// Extract the hostname from a URL string, if it parses as a URL with a host.
pub fn extract_host_from_url(url_str: &str) -> Option<String> {
    url::Url::parse(url_str)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
}

/// Assemble the option map forwarded to a WASM guest from a config entry:
/// drop the host-side shorthands (`name`, `allowed_hosts`), expand `~`/`$home`
/// variables once at this boundary, and merge the top-level `path` /
/// `collection` fields unless an explicit option of the same name exists.
///
/// Shared by rosecd's provider construction and the `rosec provider validate`
/// dry-run so both always see the same effective options. The daemon layers
/// host-managed extras (e.g. `device_id`) on top of this.
pub fn guest_options_for_entry(
    entry: &rosec_core::config::ProviderEntry,
) -> HashMap<String, serde_json::Value> {
    let expand = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => serde_json::Value::String(expand_env_vars(s)),
        other => other.clone(),
    };

    let mut options: HashMap<String, serde_json::Value> = entry
        .options
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "name" | "allowed_hosts"))
        .map(|(k, v)| (k.clone(), expand(v)))
        .collect();
    if let Some(p) = entry.path.as_ref() {
        options
            .entry("path".to_string())
            .or_insert_with(|| expand(&serde_json::Value::String(p.clone())));
    }
    if let Some(c) = entry.collection.as_ref() {
        options
            .entry("collection".to_string())
            .or_insert_with(|| serde_json::Value::String(c.clone()));
    }
    options
}

/// Expand `$option:KEY`, `$home`, `$xdg_data_home`, `$xdg_config_home`.
///
/// Variable names match `[A-Za-z0-9_:]+`. `$option:KEY` is rejected if KEY
/// is not declared in the policy's `[options]` (catches typos in policy
/// authoring rather than silently passing garbage to wasmtime). Missing
/// optional values resolve to an empty string when `allow_missing_option`
/// is `true`, allowing the caller to skip optional file entries.
fn resolve_template(
    template: &str,
    options: &HashMap<String, serde_json::Value>,
    known_options: &HashSet<&str>,
    allow_missing_option: bool,
) -> Result<String, PolicyError> {
    let mut out = String::with_capacity(template.len());
    let mut chars = template.char_indices();

    while let Some((i, c)) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }

        let var_start = i + 1;
        let mut var_end = template.len();
        let mut consumed: usize = 0;
        for (j, nc) in template[var_start..].char_indices() {
            if is_template_var_char(nc) {
                consumed += nc.len_utf8();
            } else {
                var_end = var_start + j;
                break;
            }
        }
        if var_end == template.len() {
            var_end = var_start + consumed;
        }

        let var = &template[var_start..var_end];
        for _ in 0..var.chars().count() {
            chars.next();
        }

        let resolved = if let Some(opt_key) = var.strip_prefix("option:") {
            if !known_options.contains(opt_key) {
                return Err(PolicyError::UndeclaredOptionRef(
                    template.to_string(),
                    opt_key.to_string(),
                ));
            }
            match options.get(opt_key).and_then(|v| v.as_str()) {
                Some(s) => s.to_string(),
                None if allow_missing_option => return Ok(String::new()),
                None => {
                    return Err(PolicyError::MissingRequiredOption(opt_key.to_string()));
                }
            }
        } else {
            match var {
                "home" => std::env::var("HOME").unwrap_or_default(),
                "xdg_data_home" => xdg_data_home(),
                "xdg_config_home" => xdg_config_home(),
                "" => {
                    return Err(PolicyError::UnknownTemplateVar(
                        template.to_string(),
                        "$".to_string(),
                    ));
                }
                _ => {
                    return Err(PolicyError::UnknownTemplateVar(
                        template.to_string(),
                        format!("${var}"),
                    ));
                }
            }
        };
        out.push_str(&resolved);
    }

    Ok(out)
}

fn is_template_var_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == ':'
}

/// If `host_template` is exactly `$option:KEY` (a single option ref with no
/// other characters), return `Some(KEY)`. Used by the daemon to identify
/// preopen templates whose source value comes verbatim from a user option,
/// so it can substitute the corresponding `guest_path` into the option map
/// forwarded to the WASI guest. The host keeps the resolved host path for
/// landlock and the WASI preopen; the guest only ever sees its own path.
pub fn single_option_ref(host_template: &str) -> Option<&str> {
    let key = host_template.strip_prefix("$option:")?;
    if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some(key)
    } else {
        None
    }
}

/// Lenient env-var expansion for free-form user-supplied strings (e.g.
/// option values from `config.toml`). Substitutes `$home`,
/// `$xdg_data_home`, `$xdg_config_home`, and a leading `~/`. Unknown
/// variables and `$option:KEY` refs are left literally so policy
/// resolution can handle them downstream — and so unrelated `$`
/// occurrences in passphrases or URLs aren't mangled.
pub fn expand_env_vars(input: &str) -> String {
    let normalized = if let Some(rest) = input.strip_prefix("~/") {
        match std::env::var("HOME") {
            Ok(home) if !home.is_empty() => format!("{home}/{rest}"),
            _ => return input.to_string(),
        }
    } else {
        input.to_string()
    };

    let mut out = String::with_capacity(normalized.len());
    let mut chars = normalized.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        let var_start = i + c.len_utf8();
        let mut var_end = normalized.len();
        let mut consumed: usize = 0;
        for (j, nc) in normalized[var_start..].char_indices() {
            if is_template_var_char(nc) {
                consumed += nc.len_utf8();
            } else {
                var_end = var_start + j;
                break;
            }
        }
        if var_end == normalized.len() {
            var_end = var_start + consumed;
        }
        let var = &normalized[var_start..var_end];
        let resolved = match var {
            "home" => std::env::var("HOME").ok().filter(|s| !s.is_empty()),
            "xdg_data_home" => Some(xdg_data_home()),
            "xdg_config_home" => Some(xdg_config_home()),
            _ => None,
        };
        if let Some(value) = resolved {
            out.push_str(&value);
            for _ in 0..var.chars().count() {
                chars.next();
            }
        } else {
            // Leave the original "$var" in place so policy resolution
            // ($option:) or downstream code can see it untouched.
            out.push('$');
        }
    }
    out
}

fn xdg_data_home() -> String {
    std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            std::env::var("HOME")
                .map(|h| format!("{h}/.local/share"))
                .unwrap_or_default()
        })
}

fn xdg_config_home() -> String {
    std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            std::env::var("HOME")
                .map(|h| format!("{h}/.config"))
                .unwrap_or_default()
        })
}

/// Compute the byte buffer that the `.minisig` covers: `wasm_bytes` then
/// `policy_bytes`, no separator. Substitution of either file invalidates
/// the signature.
pub fn signature_input(wasm_bytes: &[u8], policy_bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(wasm_bytes.len() + policy_bytes.len());
    buf.extend_from_slice(wasm_bytes);
    buf.extend_from_slice(policy_bytes);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn opts(pairs: &[(&str, &str)]) -> HashMap<String, serde_json::Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect()
    }

    #[test]
    fn parses_minimal_policy() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        assert_eq!(p.kind, "test");
        assert_eq!(p.network.allowed_hosts.len(), 0);
    }

    #[test]
    fn refuses_future_schema() {
        let toml = r#"
schema_version = 99
kind = "test"
name = "Test"
"#;
        let err = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap_err();
        assert!(matches!(err, PolicyError::SchemaVersionTooNew { .. }));
    }

    #[test]
    fn refuses_zero_schema() {
        let toml = r#"
schema_version = 0
kind = "test"
name = "Test"
"#;
        let err = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap_err();
        assert!(matches!(err, PolicyError::SchemaVersionTooNew { .. }));
    }

    #[test]
    fn resolves_option_template() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[[filesystem.allowed_files]]
host_template = "$option:path"
[options]
required = ["path"]
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let r = p.resolve(&opts(&[("path", "/tmp/foo.kdbx")])).unwrap();
        assert_eq!(r.allowed_files, vec![PathBuf::from("/tmp/foo.kdbx")]);
    }

    #[test]
    fn missing_required_rejects_load() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[options]
required = ["path"]
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let err = p.resolve(&opts(&[])).unwrap_err();
        assert!(matches!(err, PolicyError::MissingRequiredOption(ref k) if k == "path"));
    }

    #[test]
    fn optional_file_with_missing_option_skipped() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[[filesystem.allowed_files]]
host_template = "$option:path"
[[filesystem.allowed_files]]
host_template = "$option:key_file"
optional = true
[options]
required = ["path"]
optional = ["key_file"]
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let r = p.resolve(&opts(&[("path", "/tmp/foo.kdbx")])).unwrap();
        // Only `path` resolved; `key_file` skipped because absent + optional.
        assert_eq!(r.allowed_files, vec![PathBuf::from("/tmp/foo.kdbx")]);
    }

    #[test]
    fn rejects_undeclared_option_in_template() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[[filesystem.allowed_files]]
host_template = "$option:not_in_policy"
[options]
required = []
optional = []
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let err = p.resolve(&opts(&[])).unwrap_err();
        assert!(matches!(err, PolicyError::UndeclaredOptionRef(_, _)));
    }

    #[test]
    fn rejects_unknown_template_var() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[[filesystem.preopens]]
host_template = "$nope/foo"
guest_path = "/foo"
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let err = p.resolve(&opts(&[])).unwrap_err();
        assert!(matches!(err, PolicyError::UnknownTemplateVar(_, _)));
    }

    #[test]
    fn preopen_with_ro_prefix() {
        // SAFETY: tests run serial via TEST_ENV_MUTEX in rosec_core, but this
        // test reads HOME without mutating, which is fine.
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[[filesystem.preopens]]
host_template = "/etc/some/dir"
guest_path = "/dir"
mode = "ro"
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let r = p.resolve(&opts(&[])).unwrap();
        assert_eq!(r.allowed_paths.len(), 1);
        assert!(r.allowed_paths[0].0.starts_with("ro:"));
    }

    #[test]
    fn applies_default_for_missing_optional() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[options]
required = []
optional = ["dir"]
[options.defaults]
dir = "/var/lib/test"
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let mut o = opts(&[]);
        p.apply_defaults(&mut o).unwrap();
        assert_eq!(o.get("dir").and_then(|v| v.as_str()), Some("/var/lib/test"));
    }

    #[test]
    fn user_value_overrides_default() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[options]
required = []
optional = ["dir"]
[options.defaults]
dir = "/var/lib/test"
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let mut o = opts(&[("dir", "/custom/path")]);
        p.apply_defaults(&mut o).unwrap();
        assert_eq!(o.get("dir").and_then(|v| v.as_str()), Some("/custom/path"));
    }

    #[test]
    fn default_on_required_rejected() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[options]
required = ["dir"]
optional = []
[options.defaults]
dir = "/var/lib/test"
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let mut o = opts(&[]);
        let err = p.apply_defaults(&mut o).unwrap_err();
        assert!(matches!(err, PolicyError::DefaultOnRequiredOption(ref k) if k == "dir"));
    }

    #[test]
    fn default_on_undeclared_rejected() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[options]
required = []
optional = []
[options.defaults]
dir = "/var/lib/test"
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let mut o = opts(&[]);
        let err = p.apply_defaults(&mut o).unwrap_err();
        assert!(matches!(err, PolicyError::DefaultOnUndeclaredOption(ref k) if k == "dir"));
    }

    #[test]
    fn default_template_rejects_option_ref() {
        let toml = r#"
schema_version = 1
kind = "test"
name = "Test"
[options]
required = []
optional = ["a", "b"]
[options.defaults]
a = "$option:b"
"#;
        let p = PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap();
        let mut o = opts(&[]);
        // `$option:b` is rejected because the default-resolver passes
        // empty known_options.
        let err = p.apply_defaults(&mut o).unwrap_err();
        assert!(matches!(err, PolicyError::UndeclaredOptionRef(_, _)));
    }

    #[test]
    fn signature_input_concatenates() {
        let wasm = b"\0asm".to_vec();
        let policy = b"schema_version = 1".to_vec();
        let combined = signature_input(&wasm, &policy);
        assert_eq!(combined.len(), wasm.len() + policy.len());
        assert_eq!(&combined[..wasm.len()], &wasm[..]);
        assert_eq!(&combined[wasm.len()..], &policy[..]);
    }

    #[test]
    fn single_option_ref_matches_exact_form() {
        assert_eq!(super::single_option_ref("$option:path"), Some("path"));
        assert_eq!(
            super::single_option_ref("$option:keyring_dir"),
            Some("keyring_dir")
        );
        assert_eq!(super::single_option_ref("$option:"), None);
        assert_eq!(super::single_option_ref("$home/foo"), None);
        assert_eq!(super::single_option_ref("$option:path/sub"), None);
        assert_eq!(super::single_option_ref("prefix$option:path"), None);
    }

    #[test]
    fn expand_env_vars_leaves_option_refs_alone() {
        let s = super::expand_env_vars("$option:path");
        assert_eq!(s, "$option:path");
    }

    #[test]
    fn expand_env_vars_leaves_unknown_vars_alone() {
        let s = super::expand_env_vars("$something_else/foo");
        assert_eq!(s, "$something_else/foo");
    }

    fn hosts_policy(hosts: &[&str]) -> PluginPolicy {
        let toml = format!(
            "schema_version = 1\nkind = \"test\"\nname = \"Test\"\n[network]\nallowed_hosts = [{}]\n",
            hosts
                .iter()
                .map(|h| format!("\"{h}\""))
                .collect::<Vec<_>>()
                .join(", ")
        );
        PluginPolicy::from_toml_bytes(toml.as_bytes()).unwrap()
    }

    #[test]
    fn memory_budget_parses_from_policy_and_provider_config() {
        let policy = "schema_version = 1\nkind = 'test'\nname = 'Test'\n";
        let entry = "id = 'work'\nkind = 'test'\n";
        let parse_entry = |s: &str| toml::from_str::<rosec_core::config::ProviderEntry>(s);
        assert_eq!(
            PluginPolicy::from_toml_bytes(policy.as_bytes())
                .unwrap()
                .wasm_memory_limit_mib
                .pages(),
            4096
        );
        assert!(parse_entry(entry).unwrap().wasm_memory_limit_mib.is_none());
        let policy =
            PluginPolicy::from_toml_bytes(format!("{policy}wasm_memory_limit_mib = 32").as_bytes())
                .unwrap();
        assert_eq!(policy.wasm_memory_limit_mib.pages(), 512);
        for mib in [16, 128] {
            let entry = parse_entry(&format!("{entry}wasm_memory_limit_mib = {mib}")).unwrap();
            assert_eq!(
                entry
                    .wasm_memory_limit_mib
                    .unwrap_or(policy.wasm_memory_limit_mib)
                    .pages(),
                mib * 16
            );
        }
        for invalid in ["0", "-1", "4097", "1.5"] {
            assert!(parse_entry(&format!("{entry}wasm_memory_limit_mib = {invalid}")).is_err());
        }
    }

    #[test]
    fn effective_hosts_policy_baseline() {
        let p = hosts_policy(&["api.example.com"]);
        let e = effective_allowed_hosts(&p, None, &[], &opts(&[]));
        assert_eq!(e.hosts, vec!["api.example.com"]);
        assert!(!e.replaced);
        assert!(e.derived.is_empty());
        assert!(e.added.is_empty());
    }

    #[test]
    fn effective_hosts_user_replacement_wins_and_skips_derivation() {
        let p = hosts_policy(&["api.example.com"]);
        let user = vec!["only.example.org".to_string()];
        let e = effective_allowed_hosts(
            &p,
            Some(&user),
            &[],
            &opts(&[("base_url", "https://self-hosted.example.net/api")]),
        );
        assert_eq!(e.hosts, vec!["only.example.org"]);
        assert!(e.replaced);
        assert!(e.derived.is_empty());
    }

    #[test]
    fn effective_hosts_derives_from_url_options() {
        let p = hosts_policy(&["api.example.com"]);
        let e = effective_allowed_hosts(
            &p,
            None,
            &[],
            &opts(&[("base_url", "https://self-hosted.example.net/api")]),
        );
        assert_eq!(e.hosts, vec!["api.example.com", "self-hosted.example.net"]);
        assert_eq!(e.derived, vec!["self-hosted.example.net"]);
    }

    #[test]
    fn effective_hosts_additional_extends_and_dedupes() {
        let p = hosts_policy(&["api.example.com"]);
        let extra = vec!["api.example.com".to_string(), "proxy.corp".to_string()];
        let e = effective_allowed_hosts(&p, None, &extra, &opts(&[]));
        assert_eq!(e.hosts, vec!["api.example.com", "proxy.corp"]);
        assert_eq!(e.added, vec!["proxy.corp"]);
    }

    #[test]
    fn effective_hosts_additional_extends_replacement() {
        let p = hosts_policy(&["api.example.com"]);
        let user = vec!["only.example.org".to_string()];
        let extra = vec!["proxy.corp".to_string()];
        let e = effective_allowed_hosts(&p, Some(&user), &extra, &opts(&[]));
        assert_eq!(e.hosts, vec!["only.example.org", "proxy.corp"]);
        assert!(e.replaced);
        assert_eq!(e.added, vec!["proxy.corp"]);
    }

    #[test]
    fn unknown_options_sorted() {
        let p = hosts_policy(&[]);
        let o = opts(&[("zeta", "1"), ("alpha", "2")]);
        assert_eq!(p.unknown_options(&o), vec!["alpha", "zeta"]);
    }

    #[test]
    fn expand_env_vars_resolves_home_when_set() {
        let Ok(home) = std::env::var("HOME") else {
            return; // sandboxed test runner without $HOME — nothing to verify
        };
        if home.is_empty() {
            return;
        }
        let s = super::expand_env_vars("$home/.config/foo");
        assert_eq!(s, format!("{home}/.config/foo"));
        let s2 = super::expand_env_vars("~/Documents");
        assert_eq!(s2, format!("{home}/Documents"));
    }
}
