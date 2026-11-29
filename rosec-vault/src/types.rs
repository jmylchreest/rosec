use std::collections::HashMap;

use base64::prelude::{BASE64_STANDARD, Engine};
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const VAULT_FORMAT_VERSION: u32 = 4;
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 200_000;
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 19_456;
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 2;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 1;
pub const META_SIDECAR_VERSION: u32 = 1;

/// Password KDF used for a wrapping entry.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KdfAlgorithm {
    /// Legacy algorithm used by vault formats 2 and 3.
    #[default]
    Pbkdf2Sha256,
    Argon2id,
}

/// Versioned parameters for password key derivation. Missing fields deserialize
/// as PBKDF2 so existing v2/v3 vaults remain readable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    #[serde(default)]
    pub algorithm: KdfAlgorithm,
    pub salt: String,
    /// PBKDF2 rounds or Argon2id time cost, depending on `algorithm`.
    pub iterations: u32,
    /// Argon2id memory cost in KiB; zero for legacy PBKDF2 entries.
    #[serde(default)]
    pub memory_kib: u32,
    /// Argon2id parallelism; zero for legacy PBKDF2 entries.
    #[serde(default)]
    pub parallelism: u32,
}

impl KdfParams {
    pub fn new_random() -> Self {
        let mut salt = [0u8; 32];
        rand::rng().fill_bytes(&mut salt);
        Self {
            algorithm: KdfAlgorithm::Argon2id,
            salt: BASE64_STANDARD.encode(salt),
            iterations: DEFAULT_ARGON2_ITERATIONS,
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::new_random()
    }
}

/// A single key-wrapping entry.
///
/// Each entry wraps the same vault key with a different password-derived key.
/// New entries use Argon2id and AES-GCM; old PBKDF2/CBC/HMAC entries remain
/// supported so existing vaults can migrate without invalidating passwords.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappingEntry {
    /// Unique identifier for this wrapping entry (for add/remove operations).
    pub id: String,
    /// Optional human-readable label (e.g. "master password", "login password").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Versioned KDF parameters for this entry's password derivation.
    pub kdf: KdfParams,
    /// 1 is legacy AES-CBC + HMAC; 2 is AES-256-GCM.
    #[serde(default = "legacy_wrap_version")]
    pub wrap_version: u32,
    /// The vault key encrypted (wrapped) with the password-derived key.
    /// Format: base64(IV || AES-256-CBC(vault_key)) for v1 or
    /// base64(nonce || AES-256-GCM(vault_key)) for v2.
    pub wrapped_vault_key: String,
    /// Legacy HMAC-SHA256 over wrapped_vault_key, present for wrap version 1.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub wrapped_key_hmac: String,
}

fn legacy_wrap_version() -> u32 {
    1
}

impl WrappingEntry {
    pub fn wrapped_vault_key_bytes(&self) -> Vec<u8> {
        BASE64_STANDARD
            .decode(&self.wrapped_vault_key)
            .unwrap_or_default()
    }

    pub fn wrapped_key_hmac_bytes(&self) -> Vec<u8> {
        BASE64_STANDARD
            .decode(&self.wrapped_key_hmac)
            .unwrap_or_default()
    }
}

/// Data for a single vault item (decrypted form).
#[derive(Clone, Serialize, Deserialize)]
pub struct VaultItemData {
    /// Non-default types, encrypted with the corresponding secret values.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub content_types: HashMap<String, String>,
    pub id: String,
    pub label: String,
    pub attributes: HashMap<String, String>,
    /// Base64-encoded values, scrubbed when replaced or dropped.
    pub secrets: HashMap<String, Zeroizing<String>>,
    pub created: i64,
    pub modified: i64,
}

impl std::fmt::Debug for VaultItemData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultItemData")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("attributes", &self.attributes)
            .field(
                "secrets",
                &format_args!("[{} redacted]", self.secrets.len()),
            )
            .field("created", &self.created)
            .field("modified", &self.modified)
            .finish()
    }
}

/// Container for all vault items (decrypted form).
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct VaultData {
    pub items: Vec<VaultItemData>,
}

impl std::fmt::Debug for VaultData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultData")
            .field("items", &format_args!("[{} items]", self.items.len()))
            .finish()
    }
}

/// On-disk vault file format (v4 uses AES-GCM; v2/v3 remain readable).
///
/// The vault key is a random 32-byte key that encrypts the vault data.
/// Each `WrappingEntry` in `wrapping_entries` wraps this vault key with
/// a different password-derived key, allowing multiple passwords to
/// unlock the same vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u32,
    /// One or more key-wrapping entries. Each wraps the same vault key
    /// with a different password.
    pub wrapping_entries: Vec<WrappingEntry>,
    /// The vault data encrypted with the vault key.
    /// Format is versioned: legacy versions use CBC; v4 uses AES-256-GCM.
    pub encrypted_data: String,
    /// Legacy HMAC-SHA256 of encrypted_data. Empty/omitted for v4, where the
    /// AES-GCM authentication tag is embedded in encrypted_data.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hmac: String,
}

impl VaultFile {
    pub fn new(wrapping_entries: Vec<WrappingEntry>, encrypted_data: &[u8], hmac: &[u8]) -> Self {
        Self {
            version: VAULT_FORMAT_VERSION,
            wrapping_entries,
            encrypted_data: BASE64_STANDARD.encode(encrypted_data),
            hmac: BASE64_STANDARD.encode(hmac),
        }
    }

    pub fn encrypted_data_bytes(&self) -> Vec<u8> {
        BASE64_STANDARD
            .decode(&self.encrypted_data)
            .unwrap_or_default()
    }

    pub fn hmac_bytes(&self) -> Vec<u8> {
        BASE64_STANDARD.decode(&self.hmac).unwrap_or_default()
    }
}

/// Insensitive per-item entry persisted to `<vault>.meta`.
///
/// `attribute_hashes` carries HMAC fingerprints of attribute values (see
/// [`rosec_core::sidecar_attribute_hash`]) so `SearchItems` can match
/// pre-unlock without plaintext on disk.  `secret_names` lists the keys of
/// secrets stored on the item but never the values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaItem {
    pub id: String,
    pub label: String,
    pub attribute_hashes: HashMap<String, String>,
    pub secret_names: Vec<String>,
    pub created: i64,
    pub modified: i64,
}

impl MetaItem {
    pub fn from_item(item: &VaultItemData) -> Self {
        let attribute_hashes = item
            .attributes
            .iter()
            .filter_map(|(k, v)| rosec_core::sidecar_attribute_hash(v).map(|h| (k.clone(), h)))
            .collect();
        Self {
            id: item.id.clone(),
            label: item.label.clone(),
            attribute_hashes,
            secret_names: item.secrets.keys().cloned().collect(),
            created: item.created,
            modified: item.modified,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaSidecar {
    pub version: u32,
    pub items: Vec<MetaItem>,
}

impl MetaSidecar {
    pub fn from_items(items: &[VaultItemData]) -> Self {
        Self {
            version: META_SIDECAR_VERSION,
            items: items.iter().map(MetaItem::from_item).collect(),
        }
    }
}
