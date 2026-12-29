use std::collections::HashMap;

use base64::prelude::{BASE64_STANDARD, Engine};
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const VAULT_FORMAT_VERSION: u32 = 2;
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 200_000;
pub const META_SIDECAR_VERSION: u32 = 1;

/// Parameters for PBKDF2 key derivation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub salt: String,
    pub iterations: u32,
}

impl KdfParams {
    pub fn new_random() -> Self {
        let mut salt = [0u8; 32];
        rand::rng().fill_bytes(&mut salt);
        Self {
            salt: BASE64_STANDARD.encode(salt),
            iterations: DEFAULT_PBKDF2_ITERATIONS,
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
/// To unlock, the daemon tries each entry: password -> PBKDF2(salt, iterations) ->
/// wrapping key -> AES-unwrap(wrapped_vault_key). If the unwrapped key produces
/// a valid HMAC over the encrypted data, it's the correct vault key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappingEntry {
    /// Unique identifier for this wrapping entry (for add/remove operations).
    pub id: String,
    /// Optional human-readable label (e.g. "master password", "login password").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<rosec_core::HardwareCredential>,
    /// KDF parameters (salt + iterations) for this entry's password derivation.
    pub kdf: KdfParams,
    /// The vault key encrypted (wrapped) with the password-derived key.
    /// Format: base64(IV || AES-256-CBC(vault_key)).
    pub wrapped_vault_key: String,
    /// HMAC-SHA256 of the wrapped_vault_key bytes, keyed with a MAC key derived
    /// from the wrapping key. Used to verify correct password before attempting
    /// full vault decryption.
    pub wrapped_key_hmac: String,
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

/// On-disk vault file format (v2 with key wrapping).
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
    /// Format: base64(IV || AES-256-CBC(json(VaultData))).
    pub encrypted_data: String,
    /// HMAC-SHA256 of the encrypted_data bytes, keyed with a MAC key
    /// derived from the vault key. Used for integrity verification.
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
        Self::from_item_with_hasher(item, &rosec_core::sidecar_attribute_hasher())
    }

    fn from_item_with_hasher(item: &VaultItemData, hash: &impl Fn(&str) -> Option<String>) -> Self {
        let attribute_hashes = item
            .attributes
            .iter()
            .filter_map(|(k, v)| hash(v).map(|h| (k.clone(), h)))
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
        let hash = rosec_core::sidecar_attribute_hasher();
        Self {
            version: META_SIDECAR_VERSION,
            items: items
                .iter()
                .map(|item| MetaItem::from_item_with_hasher(item, &hash))
                .collect(),
        }
    }
}
