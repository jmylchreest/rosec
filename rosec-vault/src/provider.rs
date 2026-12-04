use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use async_trait::async_trait;
use base64::prelude::{BASE64_STANDARD, Engine};
use rosec_core::{
    AttributeDescriptor, Attributes, Capability, Fido2CredentialMeta, Fido2KeyMaterial,
    ItemAttributes, ItemMeta, ItemType, ItemUpdate, NewItem, Provider, ProviderCallbacks,
    ProviderError, ProviderStatus, SecretBytes, SecretValue, SshKeyMeta, SshPrivateKeyMaterial,
    UnlockInput, attributes_match,
};
use tokio::fs;
use tokio::sync::{RwLock, Semaphore};
use tracing::{debug, info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    crypto::{MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_PARALLELISM, MAX_ARGON2_TIME_COST},
    format,
    storage::{self, write_secret_file},
};

const MAX_WRAPPING_ENTRIES: usize = 32;
const MAX_ENTRY_KDF_ITERATIONS: u32 = 2_000_000;
const MAX_TOTAL_KDF_ITERATIONS: u64 = 8_000_000;
/// Total Argon2 effort across password slots, in KiB × passes × lanes. Memory
/// is part of the cost so a vault cannot force a larger allocation per slot by
/// using few, slow passes.
const MAX_TOTAL_ARGON2_WORK: u64 = 2_097_152;
static VAULT_LOADS: Semaphore = Semaphore::const_new(4);

type LoadedVault = (
    VaultData,
    Zeroizing<[u8; 32]>,
    Vec<WrappingEntry>,
    format::VaultVersion,
    [u8; 32],
);

async fn read_vault_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || storage::read_vault(&path))
        .await
        .map_err(std::io::Error::other)?
}

fn validate_wrapping_work(entries: &[WrappingEntry]) -> Result<(), ProviderError> {
    if entries.is_empty() || entries.len() > MAX_WRAPPING_ENTRIES {
        return Err(ProviderError::InvalidInput(
            "vault wrapping entry count is outside supported limits".into(),
        ));
    }
    let mut total_pbkdf2 = 0u64;
    let mut total_argon_work = 0u64;
    for entry in entries {
        match entry.kdf.algorithm {
            crate::types::KdfAlgorithm::Pbkdf2Sha256 => {
                let iterations = entry.kdf.iterations;
                if !(1..=MAX_ENTRY_KDF_ITERATIONS).contains(&iterations)
                    || entry.kdf.memory_kib != 0
                    || entry.kdf.parallelism != 0
                {
                    return Err(ProviderError::InvalidInput(
                        "vault entry KDF parameters are outside supported limits".into(),
                    ));
                }
                total_pbkdf2 += u64::from(iterations);
            }
            crate::types::KdfAlgorithm::Argon2id => {
                let kdf = &entry.kdf;
                if !(1..=MAX_ARGON2_TIME_COST).contains(&kdf.iterations)
                    || !(8..=MAX_ARGON2_MEMORY_KIB).contains(&kdf.memory_kib)
                    || !(1..=MAX_ARGON2_PARALLELISM).contains(&kdf.parallelism)
                    || kdf.memory_kib < 8 * kdf.parallelism
                {
                    return Err(ProviderError::InvalidInput(
                        "vault entry KDF parameters are outside supported limits".into(),
                    ));
                }
                total_argon_work += u64::from(kdf.memory_kib)
                    * u64::from(kdf.iterations)
                    * u64::from(kdf.parallelism);
            }
        }
    }
    if total_pbkdf2 > MAX_TOTAL_KDF_ITERATIONS {
        return Err(ProviderError::InvalidInput(
            "vault cumulative KDF iterations exceed the supported limit".into(),
        ));
    }
    if total_argon_work > MAX_TOTAL_ARGON2_WORK {
        return Err(ProviderError::InvalidInput(
            "vault cumulative Argon2 work exceeds the supported limit".into(),
        ));
    }
    Ok(())
}

fn decrypt_vault_data(
    file: &VaultFile,
    version: format::VaultVersion,
    vault_key: &[u8; 32],
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    if version == format::VaultVersion::V4 {
        if !file.hmac_bytes().is_empty() {
            return Err(ProviderError::AuthFailed);
        }
        return crypto::decrypt_v4(encrypted, vault_key).map_err(|_| ProviderError::AuthFailed);
    }

    let mac_key =
        crypto::derive_mac_key(vault_key).map_err(|error| ProviderError::Other(error.into()))?;
    let valid = crypto::verify_hmac(
        &*mac_key,
        &format::mac_input(version, encrypted),
        &file.hmac_bytes(),
    )
    .map_err(|error| ProviderError::Other(error.into()))?;
    if !valid {
        return Err(ProviderError::AuthFailed);
    }
    crypto::decrypt(encrypted, vault_key).map_err(|_| ProviderError::AuthFailed)
}

fn metadata_path_for(vault_path: &Path) -> PathBuf {
    let mut name = vault_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".meta");
    let mut p = vault_path.to_path_buf();
    p.set_file_name(name);
    p
}

fn load_metadata_sidecar(path: &Path) -> Option<Vec<MetaItem>> {
    let content = match std::fs::read(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            warn!(path = %path.display(), error = %e, "metadata sidecar read failed");
            return None;
        }
    };
    match serde_json::from_slice::<MetaSidecar>(&content) {
        Ok(s) if s.version == META_SIDECAR_VERSION => Some(s.items),
        Ok(s) => {
            warn!(
                path = %path.display(),
                found = s.version, expected = META_SIDECAR_VERSION,
                "metadata sidecar version mismatch — ignoring",
            );
            None
        }
        Err(e) => {
            warn!(path = %path.display(), error = %e, "metadata sidecar corrupt — ignoring");
            None
        }
    }
}

use crate::crypto;
use crate::types::{
    META_SIDECAR_VERSION, MetaItem, MetaSidecar, VaultData, VaultFile, VaultItemData, WrappingEntry,
};

struct UnlockedState {
    /// The random vault key used to encrypt/decrypt vault data.
    vault_key: Zeroizing<[u8; 32]>,
    /// Format the vault was opened with. Existing vaults keep it; only new
    /// vaults start at v4.
    version: format::VaultVersion,
    /// The current wrapping entries (preserved for re-saving).
    wrapping_entries: Vec<WrappingEntry>,
    data: VaultData,
    /// Whether in-memory data has been modified since last save.
    dirty: bool,
    disk_revision: [u8; 32],
    committed_file: Vec<u8>,
    lease: storage::Lease,
}

pub struct LocalVault {
    id: String,
    path: PathBuf,
    state: RwLock<Option<UnlockedState>>,
    callbacks: std::sync::RwLock<ProviderCallbacks>,
    /// Sidecar metadata, loaded at construction; refreshed after each save
    /// (and after unlock if it was missing).  Lets `list_items` answer
    /// while the vault is locked.
    metadata_cache: std::sync::RwLock<Option<Vec<MetaItem>>>,
}

impl LocalVault {
    pub fn new(id: impl Into<String>, path: impl AsRef<Path>) -> Self {
        let path =
            std::fs::canonicalize(path.as_ref()).unwrap_or_else(|_| path.as_ref().to_path_buf());
        let metadata = load_metadata_sidecar(&metadata_path_for(&path));
        Self {
            id: id.into(),
            path,
            state: RwLock::new(None),
            callbacks: std::sync::RwLock::new(ProviderCallbacks::default()),
            metadata_cache: std::sync::RwLock::new(metadata),
        }
    }

    fn metadata_path(&self) -> PathBuf {
        metadata_path_for(&self.path)
    }

    fn write_sidecar(&self, items: &[VaultItemData]) {
        let sidecar = MetaSidecar::from_items(items);
        let meta_path = self.metadata_path();
        match serde_json::to_vec(&sidecar) {
            Ok(bytes) => {
                if let Err(e) = write_secret_file(&meta_path, &bytes) {
                    warn!(path = %meta_path.display(), error = %e, "metadata sidecar write failed");
                } else if let Ok(mut cache) = self.metadata_cache.write() {
                    *cache = Some(sidecar.items);
                }
            }
            Err(e) => warn!(error = %e, "metadata sidecar serialize failed"),
        }
    }

    /// Load and decrypt a vault file using the given password.
    ///
    /// Tries each wrapping entry to unwrap the vault key. The first entry whose
    /// HMAC verifies is used to recover the vault key, which then decrypts the
    /// vault data.
    async fn load_vault(&self, password: &[u8]) -> Result<LoadedVault, ProviderError> {
        Self::load_from(&self.path, password).await
    }

    async fn load_from(path: &Path, password: &[u8]) -> Result<LoadedVault, ProviderError> {
        let permit = VAULT_LOADS
            .acquire()
            .await
            .map_err(|error| ProviderError::Other(error.into()))?;
        let path = path.to_path_buf();
        let password = Zeroizing::new(password.to_vec());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            Self::load_blocking(&path, &password)
        })
        .await
        .map_err(|error| ProviderError::Other(error.into()))?
    }

    fn load_blocking(path: &Path, password: &[u8]) -> Result<LoadedVault, ProviderError> {
        let content = storage::read_vault(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ProviderError::Unavailable("vault file not found".into())
            } else {
                ProviderError::Other(e.into())
            }
        })?;

        let vault_file: VaultFile =
            serde_json::from_slice(&content).map_err(|e| ProviderError::Other(e.into()))?;

        let version =
            format::VaultVersion::try_from(vault_file.version).map_err(ProviderError::Other)?;

        validate_wrapping_work(&vault_file.wrapping_entries)?;

        let mut vault_key = None;
        for entry in &vault_file.wrapping_entries {
            match crypto::unwrap_vault_key(entry, password) {
                Ok(Some(key)) => {
                    vault_key = Some(key);
                    break;
                }
                Ok(None) => continue,
                Err(e) => return Err(ProviderError::Other(e.into())),
            }
        }
        let vault_key = vault_key.ok_or(ProviderError::AuthFailed)?;

        let encrypted_data = vault_file.encrypted_data_bytes();
        let decrypted = decrypt_vault_data(&vault_file, version, &vault_key, &encrypted_data)?;

        let data = format::decode(&decrypted, version).map_err(ProviderError::Other)?;

        Ok((
            data,
            vault_key,
            vault_file.wrapping_entries,
            version,
            storage::revision(&content),
        ))
    }

    /// Create a new vault file with a random vault key wrapped by the password.
    async fn create_vault(
        &self,
        password: &[u8],
        lease: &storage::Lease,
    ) -> Result<LoadedVault, ProviderError> {
        let vault_key = crypto::generate_vault_key();
        let data = VaultData::default();

        let entry = crypto::wrap_vault_key(&vault_key, password, Some("master".to_string()))
            .map_err(|e| ProviderError::Other(e.into()))?;
        let wrapping_entries = vec![entry];

        // Zeroizing: the serialized plaintext holds every secret in the vault;
        // scrub the buffer on drop rather than leaving it in freed heap.
        //
        // New vaults start at v4. Existing vaults keep their format and gain
        // v4 only through an explicit migration.
        let version = format::VaultVersion::V4;
        validate_wrapping_work(&wrapping_entries)?;
        let plaintext = format::encode(&data, version).map_err(ProviderError::Other)?;
        let encrypted = crypto::encrypt_v4(&plaintext, &vault_key)
            .map_err(|e| ProviderError::Other(e.into()))?;
        let vault_file = VaultFile::new(wrapping_entries.clone(), &encrypted, &[]);
        let content = serde_json::to_string_pretty(&vault_file)
            .map_err(|e| ProviderError::Other(e.into()))?;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .await
                .map_err(|e| ProviderError::Other(e.into()))?;
        }

        storage::replace(lease, content.as_bytes(), None, false).map_err(ProviderError::Other)?;

        info!(path = %self.path.display(), "created new vault");

        Ok((
            data,
            vault_key,
            wrapping_entries,
            version,
            storage::revision(content.as_bytes()),
        ))
    }

    fn save(&self, state: &mut UnlockedState) -> Result<(), ProviderError> {
        let result = self.save_inner(state);
        if result.is_err() {
            // Roll back an unacknowledged mutation from our last authenticated
            // encrypted image, without retaining a second plaintext vault.
            let file: VaultFile = serde_json::from_slice(&state.committed_file)
                .map_err(|e| ProviderError::Other(e.into()))?;
            let version =
                format::VaultVersion::try_from(file.version).map_err(ProviderError::Other)?;
            let plaintext = decrypt_vault_data(
                &file,
                version,
                &state.vault_key,
                &file.encrypted_data_bytes(),
            )?;
            state.data = format::decode(&plaintext, version).map_err(ProviderError::Other)?;
            state.wrapping_entries = file.wrapping_entries;
            state.dirty = false;
        }
        result
    }

    fn save_inner(&self, state: &mut UnlockedState) -> Result<(), ProviderError> {
        if !state.dirty {
            return Ok(());
        }

        // Zeroizing: the serialized plaintext holds every secret in the vault;
        // scrub the buffer on drop rather than leaving it in freed heap.
        //
        // Keep the format the vault was opened with. Legacy vaults may still
        // move from v2 to v3 for non-text content, but never to v4 on write:
        // that would lock out older rosec builds and leave their recovery
        // snapshots unable to open the migrated vault.
        let required = format::required_version(&state.data);
        let version = if required.number() > state.version.number() {
            required
        } else {
            state.version
        };
        let plaintext = format::encode(&state.data, version).map_err(ProviderError::Other)?;
        let (encrypted, hmac): (Vec<u8>, Vec<u8>) = if version == format::VaultVersion::V4 {
            let encrypted = crypto::encrypt_v4(&plaintext, &state.vault_key)
                .map_err(|e| ProviderError::Other(e.into()))?;
            // v4 authenticates with the GCM tag; no separate HMAC is written.
            (encrypted, Vec::new())
        } else {
            let mac_key = crypto::derive_mac_key(&*state.vault_key)
                .map_err(|e| ProviderError::Other(e.into()))?;
            let encrypted = crypto::encrypt(&plaintext, &state.vault_key);
            let hmac = crypto::compute_hmac(&*mac_key, &format::mac_input(version, &encrypted))
                .map_err(|e| ProviderError::Other(e.into()))?;
            (encrypted, hmac.to_vec())
        };

        validate_wrapping_work(&state.wrapping_entries)?;
        let mut vault_file = VaultFile::new(state.wrapping_entries.clone(), &encrypted, &hmac);
        vault_file.version = version.number();
        let content = serde_json::to_string_pretty(&vault_file)
            .map_err(|e| ProviderError::Other(e.into()))?;

        storage::replace(
            &state.lease,
            content.as_bytes(),
            Some(state.disk_revision),
            false,
        )
        .map_err(ProviderError::Other)?;
        state.disk_revision = storage::revision(content.as_bytes());
        state.committed_file = content.into_bytes();
        state.version = version;

        // Vault-first ordering: a crash here leaves the sidecar stale, not
        // ghost-pathed.  Sidecar errors are warn-logged, not fatal.
        self.write_sidecar(&state.data.items);

        state.dirty = false;
        debug!(path = %self.path.display(), "saved vault");
        Ok(())
    }

    /// Restore an encrypted recovery snapshot. The vault must be locked in every
    /// process. The current encrypted file is itself retained as a recovery point.
    /// Password is for the snapshot, which may predate a password change.
    pub async fn restore_snapshot(
        &self,
        snapshot: &Path,
        password: &[u8],
    ) -> Result<(), ProviderError> {
        let guard = self.state.write().await;
        if guard.is_some() {
            return Err(ProviderError::InvalidInput(
                "lock the vault before restoring a snapshot".into(),
            ));
        }
        let lease = storage::acquire(&self.path).map_err(ProviderError::Other)?;
        let (data, _, _, _, verified_revision) = Self::load_from(snapshot, password).await?;
        let bytes = read_vault_file(snapshot)
            .await
            .map_err(|e| ProviderError::Other(e.into()))?;
        if storage::revision(&bytes) != verified_revision {
            return Err(ProviderError::Unavailable(
                "snapshot changed while being verified".into(),
            ));
        }
        let current = read_vault_file(&self.path)
            .await
            .map_err(|e| ProviderError::Other(e.into()))?;
        storage::replace(&lease, &bytes, Some(storage::revision(&current)), true)
            .map_err(ProviderError::Other)?;
        // A failed sidecar refresh must not leave metadata from the replaced vault.
        let meta = self.metadata_path();
        match std::fs::remove_file(&meta) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(ProviderError::Other(e.into())),
        }
        if let Ok(mut cache) = self.metadata_cache.write() {
            *cache = None;
        }
        self.write_sidecar(&data.items);
        Ok(())
    }

    /// On-disk path of this vault file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn meta_item_to_locked_meta(&self, item: MetaItem, provider_id: &str) -> ItemMeta {
        let mut attributes: Attributes = item
            .attribute_hashes
            .keys()
            .map(|k| (k.clone(), String::new()))
            .collect();
        if item.secret_names.iter().any(|n| n == "totp") {
            attributes.insert(rosec_core::ATTR_TOTP.to_string(), "true".to_string());
        }
        ItemMeta {
            id: item.id,
            provider_id: provider_id.to_string(),
            label: item.label,
            attributes,
            created: Some(
                SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(item.created as u64),
            ),
            modified: Some(
                SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(item.modified as u64),
            ),
            locked: true,
            attribute_hashes: Some(item.attribute_hashes),
        }
    }

    fn item_to_meta(&self, item: &VaultItemData, provider_id: &str) -> ItemMeta {
        let mut attributes = item.attributes.clone();
        if item.secrets.contains_key("totp") {
            attributes.insert(rosec_core::ATTR_TOTP.to_string(), "true".to_string());
        }
        ItemMeta {
            id: item.id.clone(),
            provider_id: provider_id.to_string(),
            label: item.label.clone(),
            attributes,
            created: Some(
                SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(item.created as u64),
            ),
            modified: Some(
                SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(item.modified as u64),
            ),
            locked: false,
            attribute_hashes: None,
        }
    }
}

impl std::fmt::Debug for LocalVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalVault")
            .field("id", &self.id)
            .field("path", &self.path)
            .field("unlocked", &self.state.try_read().map(|g| g.is_some()))
            .finish()
    }
}

/// Helper: build an `AttributeDescriptor` with `'static` lifetimes.
const fn desc(
    name: &'static str,
    sensitive: bool,
    item_types: &'static [&'static str],
    description: &'static str,
) -> AttributeDescriptor {
    AttributeDescriptor {
        name,
        sensitive,
        item_types,
        description,
    }
}

/// Catalogue of attributes the local vault can store per item type.
///
/// These mirror the Bitwarden PM descriptors where applicable, so that items
/// created locally and items synced from a remote backend produce a consistent
/// attribute namespace.
static LOCAL_VAULT_ATTRIBUTES: &[AttributeDescriptor] = &[
    desc("name", false, &[], "Item display name"),
    desc(
        rosec_core::ATTR_TYPE,
        false,
        &[],
        "Item type (generic, login, ssh-key, note, card, identity)",
    ),
    desc("notes", true, &[], "Free-form notes (always sensitive)"),
    desc(
        "username",
        false,
        &["login"],
        "Login username (public per attribute-model decision)",
    ),
    desc("password", true, &["login"], "Login password"),
    desc("totp", true, &["login"], "TOTP seed / otpauth URI"),
    desc("uri", false, &["login"], "Primary login URI"),
    desc("private_key", true, &["ssh-key"], "SSH private key (PEM)"),
    desc("public_key", false, &["ssh-key"], "SSH public key"),
    desc("fingerprint", false, &["ssh-key"], "SSH key fingerprint"),
    desc("cardholder", true, &["card"], "Cardholder name (PII)"),
    desc("number", true, &["card"], "Card number"),
    desc(
        "brand",
        false,
        &["card"],
        "Card brand (Visa, Mastercard, etc.)",
    ),
    desc("exp_month", true, &["card"], "Card expiration month"),
    desc("exp_year", true, &["card"], "Card expiration year"),
    desc("code", true, &["card"], "Card security code (CVV)"),
    desc(
        "title",
        true,
        &["identity"],
        "Identity title (Mr, Ms, etc.)",
    ),
    desc("first_name", true, &["identity"], "First name"),
    desc("middle_name", true, &["identity"], "Middle name"),
    desc("last_name", true, &["identity"], "Last name"),
    desc("username", true, &["identity"], "Identity username (PII)"),
    desc("company", true, &["identity"], "Company name"),
    desc("ssn", true, &["identity"], "Social Security Number"),
    desc("passport_number", true, &["identity"], "Passport number"),
    desc(
        "license_number",
        true,
        &["identity"],
        "Driver's license number",
    ),
    desc("email", true, &["identity"], "Identity email address (PII)"),
    desc("phone", true, &["identity"], "Identity phone number (PII)"),
    desc("address1", true, &["identity"], "Address line 1"),
    desc("address2", true, &["identity"], "Address line 2"),
    desc("address3", true, &["identity"], "Address line 3"),
    desc("city", true, &["identity"], "City"),
    desc("state", true, &["identity"], "State / province"),
    desc("postal_code", true, &["identity"], "Postal / ZIP code"),
    desc("country", true, &["identity"], "Country"),
    // Notes use only the common "notes" attribute (always sensitive).
    // Generic items use only common attributes + a "secret" sensitive attribute.
    desc("secret", true, &["generic"], "Generic secret value"),
];

#[async_trait]
impl Provider for LocalVault {
    fn id(&self) -> &str {
        &self.id
    }

    fn name(&self) -> &str {
        "Local Vault"
    }

    fn kind(&self) -> &str {
        "local"
    }

    fn capabilities(&self) -> &'static [Capability] {
        &[
            Capability::Write,
            Capability::Ssh,
            Capability::Fido2,
            Capability::KeyWrapping,
            Capability::PasswordChange,
            Capability::Totp,
            Capability::MetadataCache,
        ]
    }

    fn available_attributes(&self) -> &'static [AttributeDescriptor] {
        LOCAL_VAULT_ATTRIBUTES
    }

    fn supported_item_types(&self) -> &'static [ItemType] {
        &[
            ItemType::Generic,
            ItemType::Login,
            ItemType::SshKey,
            ItemType::Note,
            ItemType::Card,
            ItemType::Identity,
        ]
    }

    async fn status(&self) -> Result<ProviderStatus, ProviderError> {
        let guard = self.state.read().await;
        let locked = guard.is_none();

        Ok(ProviderStatus {
            locked,
            last_sync: None,
            cached: false,
            offline_cache: false,
            last_cache_write: None,
        })
    }

    fn needs_new_password_confirmation(&self) -> bool {
        // Confirmation is required when the vault file does not yet exist.
        // The daemon will prompt the user to enter the password twice before
        // calling unlock(), so that a typo cannot silently create a vault
        // with a wrong (unrecoverable) password.
        !self.path.exists()
    }

    async fn unlock(&self, input: UnlockInput) -> Result<(), ProviderError> {
        let password = match input {
            UnlockInput::Password(pw) => pw,
            UnlockInput::WithRegistration { password, .. }
            | UnlockInput::WithAuth { password, .. } => password,
        };

        if password.is_empty() {
            return Err(ProviderError::InvalidInput(
                "password cannot be empty".into(),
            ));
        }

        let mut guard = self.state.write().await;

        if guard.is_some() {
            debug!("provider already unlocked");
            return Ok(());
        }

        let lease = storage::acquire(&self.path).map_err(ProviderError::Other)?;
        let password_bytes = password.as_bytes();
        let (data, vault_key, wrapping_entries, version, disk_revision) =
            match self.load_vault(password_bytes).await {
                Ok(result) => result,
                Err(ProviderError::Unavailable(_)) => {
                    info!("vault not found, creating new vault");
                    self.create_vault(password_bytes, &lease).await?
                }
                Err(e) => return Err(e),
            };

        // Populate sidecar on first unlock if it wasn't already loaded.
        // Closes the cold-start gap where SearchItems would return empty
        // until the first item write.
        let needs_sidecar = self
            .metadata_cache
            .read()
            .map(|c| c.is_none())
            .unwrap_or(true);
        if needs_sidecar {
            self.write_sidecar(&data.items);
        }

        let committed_file = read_vault_file(&self.path)
            .await
            .map_err(|e| ProviderError::Other(e.into()))?;
        if storage::revision(&committed_file) != disk_revision {
            return Err(ProviderError::Unavailable(
                "vault changed during unlock".into(),
            ));
        }
        *guard = Some(UnlockedState {
            vault_key,
            version,
            wrapping_entries,
            data,
            dirty: false,
            disk_revision,
            committed_file,
            lease,
        });

        info!("provider unlocked");

        let callbacks = self
            .callbacks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = callbacks.on_unlocked {
            cb();
        }

        Ok(())
    }

    async fn lock(&self) -> Result<(), ProviderError> {
        let mut guard = self.state.write().await;

        if guard.is_none() {
            return Ok(());
        }

        *guard = None;
        info!("provider locked");

        let callbacks = self
            .callbacks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = callbacks.on_locked {
            cb();
        }

        Ok(())
    }

    /// Change the unlock password for this vault.
    ///
    /// Finds the wrapping entry that `old_password` successfully unwraps, adds
    /// a new wrapping entry for `new_password` (inheriting the old entry's
    /// label), then removes the old entry.  The vault key itself is unchanged —
    /// only the key-wrapping layer is rotated.
    ///
    /// Returns `ProviderError::AuthFailed` if `old_password` doesn't match any
    /// wrapping entry.  Returns `ProviderError::Locked` if the vault is locked.
    async fn change_password(
        &self,
        old_password: Zeroizing<String>,
        new_password: Zeroizing<String>,
    ) -> Result<(), ProviderError> {
        let mut guard = self.state.write().await;
        let state = guard.as_mut().ok_or(ProviderError::Locked)?;

        let old_entry_idx = state
            .wrapping_entries
            .iter()
            .position(|entry| {
                crypto::unwrap_vault_key(entry, old_password.as_bytes())
                    .ok()
                    .flatten()
                    .is_some()
            })
            .ok_or(ProviderError::AuthFailed)?;

        let label = state.wrapping_entries[old_entry_idx].label.clone();

        let new_entry = crypto::wrap_vault_key(&state.vault_key, new_password.as_bytes(), label)
            .map_err(|e| ProviderError::Other(e.into()))?;

        // Validate the replacement set before touching the unlocked state: a
        // refused slot must not leave a half-changed entry list behind.
        let old_entry_id = state.wrapping_entries[old_entry_idx].id.clone();
        let mut entries = state.wrapping_entries.clone();
        entries.push(new_entry);
        entries.retain(|e| e.id != old_entry_id);
        validate_wrapping_work(&entries)?;
        state.wrapping_entries = entries;
        state.dirty = true;

        self.save(state)?;
        drop(guard);

        info!("vault password changed");
        Ok(())
    }

    async fn list_items(&self) -> Result<Vec<ItemMeta>, ProviderError> {
        let guard = self.state.read().await;
        if let Some(state) = guard.as_ref() {
            return Ok(state
                .data
                .items
                .iter()
                .map(|item| self.item_to_meta(item, &self.id))
                .collect());
        }
        drop(guard);

        let cached = self
            .metadata_cache
            .read()
            .ok()
            .and_then(|c| c.clone())
            .ok_or(ProviderError::Locked)?;
        Ok(cached
            .into_iter()
            .map(|m| self.meta_item_to_locked_meta(m, &self.id))
            .collect())
    }

    async fn search(&self, attrs: &Attributes) -> Result<Vec<ItemMeta>, ProviderError> {
        let guard = self.state.read().await;
        let state = guard.as_ref().ok_or(ProviderError::Locked)?;

        let items: Vec<ItemMeta> = state
            .data
            .items
            .iter()
            .filter(|item| attributes_match(&item.attributes, attrs))
            .map(|item| self.item_to_meta(item, &self.id))
            .collect();

        Ok(items)
    }

    async fn get_secret_attr(&self, id: &str, attr: &str) -> Result<SecretBytes, ProviderError> {
        self.get_secret_value(id, attr)
            .await
            .map(|value| value.bytes)
    }
    async fn get_secret_value(&self, id: &str, attr: &str) -> Result<SecretValue, ProviderError> {
        let guard = self.state.read().await;
        let state = guard.as_ref().ok_or(ProviderError::Locked)?;
        let item = state
            .data
            .items
            .iter()
            .find(|i| i.id == id)
            .ok_or(ProviderError::NotFound)?;
        let bytes = item
            .secrets
            .get(attr)
            .and_then(|s| BASE64_STANDARD.decode(s.as_str()).ok())
            .ok_or(ProviderError::NotFound)?;
        Ok(SecretValue {
            bytes: SecretBytes::new(bytes),
            content_type: item
                .content_types
                .get(attr)
                .cloned()
                .unwrap_or_else(|| "text/plain".into()),
        })
    }

    async fn get_item_attributes(&self, id: &str) -> Result<ItemAttributes, ProviderError> {
        let guard = self.state.read().await;
        let state = guard.as_ref().ok_or(ProviderError::Locked)?;

        let item = state
            .data
            .items
            .iter()
            .find(|item| item.id == id)
            .ok_or(ProviderError::NotFound)?;

        Ok(ItemAttributes {
            public: item.attributes.clone(),
            secret_names: item.secrets.keys().cloned().collect(),
        })
    }

    async fn create_item(&self, item: NewItem, replace: bool) -> Result<String, ProviderError> {
        item.validate()?;

        let mut guard = self.state.write().await;
        let state = guard.as_mut().ok_or(ProviderError::Locked)?;

        // Storage-time attributes carry the `rosec:type` stamp derived from the
        // typed `item_type` field.  This stamp is *never* used to identify
        // matching items — it would diverge from `SearchItems`, which never
        // sees the stamp on the query side.  Matching uses the raw client
        // attributes; the stamp is applied only on insert/update.
        let mut stored_attributes = item.attributes.clone();
        if let Some(ref item_type) = item.item_type {
            stored_attributes.insert(rosec_core::ATTR_TYPE.to_string(), item_type.to_string());
        }

        // Find existing items that the new item duplicates.  Order
        // deterministically: most recently modified first, then by id ASC for
        // a stable tiebreak across runs (HashMap iteration order is not
        // reproducible).
        //
        // Items carrying client attributes are matched by attribute subset
        // (canonical Secret Service semantics).  An item with *no* client
        // attributes can't be identified that way — an empty query subset-
        // matches every existing item — so its label is its identity instead.
        // That keeps attribute-less CLI items (a bare note, an API token)
        // from colliding with unrelated entries while still detecting a
        // genuine same-label duplicate.
        let mut matches: Vec<usize> = state
            .data
            .items
            .iter()
            .enumerate()
            .filter(|(_, i)| {
                if item.attributes.is_empty() {
                    i.label == item.label
                } else {
                    attributes_match(&i.attributes, &item.attributes)
                }
            })
            .map(|(idx, _)| idx)
            .collect();
        matches.sort_by(|&a, &b| {
            let ia = &state.data.items[a];
            let ib = &state.data.items[b];
            ib.modified
                .cmp(&ia.modified)
                .then_with(|| ia.id.cmp(&ib.id))
        });

        if let Some(&idx) = matches.first() {
            if !replace {
                return Err(ProviderError::AlreadyExists);
            }

            let existing = &mut state.data.items[idx];
            existing.label = item.label.clone();
            existing.attributes = stored_attributes;
            existing.secrets = item
                .secrets
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        Zeroizing::new(BASE64_STANDARD.encode(v.as_slice())),
                    )
                })
                .collect();
            existing.content_types = item.content_types.clone();
            existing.modified = chrono::Utc::now().timestamp();

            let id = existing.id.clone();
            state.dirty = true;

            self.save(state)?;
            drop(guard);

            return Ok(id);
        }

        let id = Uuid::new_v4().to_string();
        let now = chrono::Utc::now().timestamp();

        let secrets: HashMap<_, _> = item
            .secrets
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    Zeroizing::new(BASE64_STANDARD.encode(v.as_slice())),
                )
            })
            .collect();

        let new_item = VaultItemData {
            content_types: item.content_types,
            id: id.clone(),
            label: item.label,
            attributes: stored_attributes,
            secrets,
            created: now,
            modified: now,
        };

        state.data.items.push(new_item);
        state.dirty = true;

        self.save(state)?;
        drop(guard);

        info!(item_id = %id, "created item");
        Ok(id)
    }

    async fn update_item(&self, id: &str, update: ItemUpdate) -> Result<(), ProviderError> {
        if let Some(ref attrs) = update.attributes {
            for key in rosec_core::RESERVED_ATTRIBUTES {
                if attrs.contains_key(*key) {
                    return Err(ProviderError::InvalidInput(
                        format!("reserved attribute name: {}", key).into(),
                    ));
                }
            }
        }

        let mut guard = self.state.write().await;
        let state = guard.as_mut().ok_or(ProviderError::Locked)?;

        let item = state
            .data
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or(ProviderError::NotFound)?;

        if update.content_types.keys().any(|key| {
            !item.secrets.contains_key(key)
                && !update.secrets.as_ref().is_some_and(|s| s.contains_key(key))
        }) {
            return Err(ProviderError::InvalidInput(
                "content type has no corresponding secret".into(),
            ));
        }
        let now = chrono::Utc::now().timestamp();

        if let Some(label) = update.label {
            item.label = label;
        }

        if let Some(attrs) = update.attributes {
            item.attributes = attrs;
        }

        // Stamp rosec:type from the typed item_type field.
        // Applied after attribute replacement so the caller-provided type
        // always wins, even if they also replaced all attributes.
        if let Some(item_type) = update.item_type {
            item.attributes
                .insert(rosec_core::ATTR_TYPE.to_string(), item_type.to_string());
        }

        if let Some(secrets) = update.secrets {
            for (k, v) in secrets {
                item.secrets
                    .insert(k, Zeroizing::new(BASE64_STANDARD.encode(v.as_slice())));
            }
        }

        for (key, content_type) in update.content_types {
            if content_type == "text/plain" {
                item.content_types.remove(&key);
            } else {
                item.content_types.insert(key, content_type);
            }
        }
        item.modified = now;
        state.dirty = true;

        self.save(state)?;
        drop(guard);

        info!(item_id = %id, "updated item");
        Ok(())
    }

    async fn delete_item(&self, id: &str) -> Result<(), ProviderError> {
        let mut guard = self.state.write().await;
        let state = guard.as_mut().ok_or(ProviderError::Locked)?;

        let initial_len = state.data.items.len();
        state.data.items.retain(|item| item.id != id);

        if state.data.items.len() == initial_len {
            return Err(ProviderError::NotFound);
        }

        state.dirty = true;

        self.save(state)?;
        drop(guard);

        info!(item_id = %id, "deleted item");
        Ok(())
    }

    async fn list_ssh_keys(&self) -> Result<Vec<SshKeyMeta>, ProviderError> {
        let guard = self.state.read().await;
        let state = guard.as_ref().ok_or(ProviderError::Locked)?;
        Ok(state
            .data
            .items
            .iter()
            .filter(|item| crate::ssh::is_ssh_key_item(item))
            .map(|item| crate::ssh::item_to_ssh_key_meta(item, &self.id))
            .collect())
    }

    async fn get_ssh_private_key(&self, id: &str) -> Result<SshPrivateKeyMaterial, ProviderError> {
        let guard = self.state.read().await;
        let state = guard.as_ref().ok_or(ProviderError::Locked)?;
        let item = state
            .data
            .items
            .iter()
            .find(|item| item.id == id)
            .ok_or(ProviderError::NotFound)?;
        crate::ssh::item_ssh_private_key(item)
    }

    async fn list_fido2_credentials(&self) -> Result<Vec<Fido2CredentialMeta>, ProviderError> {
        let guard = self.state.read().await;
        let state = guard.as_ref().ok_or(ProviderError::Locked)?;
        Ok(state
            .data
            .items
            .iter()
            .filter(|item| crate::fido2::is_fido2_item(item))
            .filter_map(|item| crate::fido2::item_to_fido2_meta(item, &self.id))
            .collect())
    }

    async fn get_fido2_key(
        &self,
        item_id: &str,
        credential_id: &str,
    ) -> Result<Fido2KeyMaterial, ProviderError> {
        let guard = self.state.read().await;
        let state = guard.as_ref().ok_or(ProviderError::Locked)?;
        let item = state
            .data
            .items
            .iter()
            .find(|item| item.id == item_id)
            .ok_or(ProviderError::NotFound)?;
        crate::fido2::item_fido2_key(item, credential_id)
    }

    /// Local vaults have no remote source — nothing to sync.
    async fn sync(&self) -> Result<(), ProviderError> {
        Ok(())
    }

    /// Local vaults have no remote source — never "changed".
    async fn check_remote_changed(&self) -> Result<bool, ProviderError> {
        Ok(false)
    }

    fn set_event_callbacks(&self, callbacks: ProviderCallbacks) -> Result<(), ProviderError> {
        let mut guard = self
            .callbacks
            .write()
            .map_err(|_| ProviderError::Other(anyhow::anyhow!("callbacks lock poisoned")))?;
        *guard = callbacks;
        Ok(())
    }

    async fn add_password(
        &self,
        current_password: &[u8],
        password: &[u8],
        label: String,
    ) -> Result<String, ProviderError> {
        if password.is_empty() {
            return Err(ProviderError::InvalidInput(
                "password cannot be empty".into(),
            ));
        }
        if label.is_empty() {
            return Err(ProviderError::InvalidInput(
                "password label cannot be empty".into(),
            ));
        }

        let mut guard = self.state.write().await;
        let state = guard.as_mut().ok_or(ProviderError::Locked)?;

        if !state.wrapping_entries.iter().any(|entry| {
            crypto::unwrap_vault_key(entry, current_password)
                .ok()
                .flatten()
                .is_some_and(|key| *key == *state.vault_key)
        }) {
            return Err(ProviderError::AuthFailed);
        }

        if state
            .wrapping_entries
            .iter()
            .any(|e| e.label.as_deref() == Some(label.as_str()))
        {
            return Err(ProviderError::InvalidInput(
                format!("a password with label '{label}' already exists").into(),
            ));
        }

        if state.wrapping_entries.len() >= MAX_WRAPPING_ENTRIES {
            return Err(ProviderError::InvalidInput(
                "vault already has the maximum number of wrapping entries".into(),
            ));
        }

        let entry = crypto::wrap_vault_key(&state.vault_key, password, Some(label))
            .map_err(|e| ProviderError::Other(e.into()))?;
        let id = entry.id.clone();
        let mut entries = state.wrapping_entries.clone();
        entries.push(entry);
        validate_wrapping_work(&entries)?;
        state.wrapping_entries = entries;
        state.dirty = true;

        self.save(state)?;
        drop(guard);

        info!(entry_id = %id, "added wrapping entry");
        Ok(id)
    }

    async fn remove_password(
        &self,
        current_password: &[u8],
        entry_id: &str,
    ) -> Result<(), ProviderError> {
        let mut guard = self.state.write().await;
        let state = guard.as_mut().ok_or(ProviderError::Locked)?;

        if !state.wrapping_entries.iter().any(|entry| {
            crypto::unwrap_vault_key(entry, current_password)
                .ok()
                .flatten()
                .is_some_and(|key| *key == *state.vault_key)
        }) {
            return Err(ProviderError::AuthFailed);
        }

        if state.wrapping_entries.len() <= 1 {
            return Err(ProviderError::InvalidInput(
                "cannot remove the last wrapping entry".into(),
            ));
        }

        let initial_len = state.wrapping_entries.len();
        state.wrapping_entries.retain(|e| e.id != entry_id);

        if state.wrapping_entries.len() == initial_len {
            return Err(ProviderError::NotFound);
        }

        state.dirty = true;

        self.save(state)?;
        drop(guard);

        info!(entry_id = %entry_id, "removed wrapping entry");
        Ok(())
    }

    async fn list_passwords(&self) -> Result<Vec<(String, Option<String>)>, ProviderError> {
        let guard = self.state.read().await;
        let state = guard.as_ref().ok_or(ProviderError::Locked)?;

        Ok(state
            .wrapping_entries
            .iter()
            .map(|e| (e.id.clone(), e.label.clone()))
            .collect())
    }
}

#[cfg(test)]
#[path = "provider_tests.rs"]
mod tests;
