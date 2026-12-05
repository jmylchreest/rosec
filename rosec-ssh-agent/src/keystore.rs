//! In-memory key store.
//!
//! The [`KeyStore`] holds all SSH keys currently available from unlocked
//! providers.  It is populated by `rosecd` after each vault sync and cleared
//! when a provider is locked.
//!
//! The store is accessed from two places:
//! - The SSH agent [`Session`][crate::session::AgentSession] for signing.
//! - The FUSE filesystem (`rosec-fuse`) for public-key file content and
//!   config snippet generation.
//!
//! Thread safety: all mutations go through `Arc<RwLock<KeyStore>>`.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use ssh_key::{HashAlg, PrivateKey};
use tracing::debug;
use zeroize::Zeroize;

/// An individual SSH key entry in the store.
#[derive(Clone)]
pub struct KeyEntry {
    /// Provider-scoped ID of the vault item this key came from. Combined
    /// with `provider_id` this forms a stable identity used to detect
    /// "same key, different vault item" swaps during the sign-confirm
    /// flow (see [`Session::sign`](crate::session::SshAgent::sign)).
    pub item_id: String,

    /// Human-readable name of the vault item this key came from.
    pub item_name: String,

    /// Provider that owns this key.
    pub provider_id: String,

    /// The private key (zeroized on drop via `ssh_key::PrivateKey`).
    pub private_key: PrivateKey,

    /// SHA-256 fingerprint string (e.g. `"SHA256:abc123…"`).
    pub fingerprint: String,

    /// OpenSSH wire-format public key (the `authorized_keys` line).
    pub public_key_openssh: String,

    /// Host patterns from `custom.ssh_host` / `custom.ssh-host` fields.
    /// Multiple patterns are supported (one per field, or newline-separated).
    pub ssh_hosts: Vec<String>,

    /// Git-signing principals from `custom.ssh_signing_principal` /
    /// `custom.ssh-signing-principal` fields.  Each (key, principal) pair
    /// becomes one line in the FUSE-synthesised `allowed_signers` file;
    /// keys with no principals here are excluded entirely so the file
    /// only trusts identities the user explicitly opted in to.
    pub signing_principals: Vec<String>,

    /// SSH username from `custom.ssh_user` / `custom.ssh-user` field.
    /// Emitted as `User <value>` in generated SSH config snippets.
    pub ssh_user: Option<String>,

    /// Whether to require interactive confirmation before signing.
    /// Set when the vault item has `custom.ssh_confirm = "true"`.
    pub require_confirm: bool,

    /// Last revision timestamp — used for conflict resolution in config.d/.
    pub revision_date: Option<SystemTime>,
}

impl std::fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyEntry")
            .field("item_name", &self.item_name)
            .field("provider_id", &self.provider_id)
            .field("fingerprint", &self.fingerprint)
            .field("ssh_hosts", &self.ssh_hosts)
            .field("require_confirm", &self.require_confirm)
            .finish_non_exhaustive()
    }
}

impl Drop for KeyEntry {
    fn drop(&mut self) {
        // PrivateKey implements ZeroizeOnDrop internally via zeroize, but we
        // also clear our derived string fields that contain public info only —
        // private key material lives solely in `self.private_key`.
        self.item_name.zeroize();
    }
}

/// Shared, thread-safe key store.
///
/// Create with [`KeyStore::new`] and share via [`Arc::clone`].
///
/// Multiple vault items may share the same key material (and therefore the
/// same fingerprint).  The store keeps **all** entries so that each item's
/// SSH config metadata (`ssh_hosts`, `ssh_user`, etc.) is preserved.  The
/// SSH agent protocol only needs the key material once per fingerprint, so
/// [`unique_keys`](Self::unique_keys) returns one entry per fingerprint for
/// `request_identities`, while [`iter`](Self::iter) returns every entry for
/// FUSE snapshot / config snippet generation.
#[derive(Debug, Default)]
pub struct KeyStore {
    /// Entries grouped by SHA-256 fingerprint.
    ///
    /// Each fingerprint maps to one or more vault items that share that key.
    /// The first entry in each Vec is used for signing (key material is
    /// identical across entries with the same fingerprint).
    entries: HashMap<String, KeyGroup>,
    next_generation: u64,
}

#[derive(Debug)]
struct KeyGroup {
    entries: Vec<KeyEntry>,
    generation: u64,
}

impl KeyGroup {
    fn signing_entry(&self) -> Option<&KeyEntry> {
        self.entries
            .iter()
            .find(|entry| entry.require_confirm)
            .or_else(|| self.entries.first())
    }
}

impl KeyStore {
    /// Create an empty key store.
    pub fn new() -> Arc<RwLock<Self>> {
        Arc::new(RwLock::new(Self::default()))
    }

    /// Insert a key entry, appending to any existing entries with the same
    /// fingerprint.
    pub fn insert(&mut self, entry: KeyEntry) {
        self.next_generation = self.next_generation.wrapping_add(1);
        debug!(
            fingerprint = %entry.fingerprint,
            item = %entry.item_name,
            "keystore: adding key"
        );
        let group = self
            .entries
            .entry(entry.fingerprint.clone())
            .or_insert_with(|| KeyGroup {
                entries: Vec::new(),
                generation: self.next_generation,
            });
        group.generation = self.next_generation;
        group.entries.push(entry);
    }

    /// Replace the provider snapshot, retaining the signing generation for
    /// identities that stayed available under the same item and policy.
    pub fn replace_snapshot(&mut self, entries: Vec<KeyEntry>) {
        let mut replacement = Self {
            entries: HashMap::new(),
            next_generation: self.next_generation,
        };
        for entry in entries {
            replacement.insert(entry);
        }
        for (fingerprint, group) in &mut replacement.entries {
            let Some(previous) = self.entries.get(fingerprint) else {
                continue;
            };
            if let (Some(old), Some(new)) = (previous.signing_entry(), group.signing_entry())
                && old.provider_id == new.provider_id
                && old.item_id == new.item_id
                && old.item_name == new.item_name
                && old.require_confirm == new.require_confirm
            {
                group.generation = previous.generation;
            }
        }
        *self = replacement;
    }

    /// Remove all keys belonging to a specific provider.
    pub fn remove_provider(&mut self, provider_id: &str) {
        let mut removed = 0;
        self.entries.retain(|_, group| {
            let before = group.entries.len();
            group
                .entries
                .retain(|entry| entry.provider_id != provider_id);
            let removed_from_group = before - group.entries.len();
            if removed_from_group != 0 {
                self.next_generation = self.next_generation.wrapping_add(1);
                group.generation = self.next_generation;
                removed += removed_from_group;
            }
            !group.entries.is_empty()
        });
        debug!(provider = %provider_id, removed, "keystore: removed keys for provider");
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub(crate) fn signing_key(&self, fingerprint: &str) -> Option<(&KeyEntry, u64)> {
        let group = self.entries.get(fingerprint)?;
        Some((group.signing_entry()?, group.generation))
    }

    /// Look up a key by its SHA-256 fingerprint string.
    ///
    /// Prefer an entry that requires confirmation so any active copy's
    /// policy applies to the shared signing key.
    pub fn get_by_fingerprint(&self, fingerprint: &str) -> Option<&KeyEntry> {
        self.signing_key(fingerprint).map(|(entry, _)| entry)
    }

    /// Iterate **all** entries (including multiple vault items that share the
    /// same key material).
    ///
    /// Used by the FUSE snapshot builder and config snippet generator, which
    /// need per-item metadata even when key material is duplicated.
    pub fn iter(&self) -> impl Iterator<Item = &KeyEntry> {
        self.entries.values().flat_map(|group| &group.entries)
    }

    /// Iterate one entry per unique fingerprint.
    ///
    /// Used by `request_identities` in the SSH agent protocol — the client
    /// identifies keys by public key, so advertising the same key twice is
    /// redundant.
    pub fn unique_keys(&self) -> impl Iterator<Item = &KeyEntry> {
        self.entries
            .values()
            .filter_map(|group| group.entries.first())
    }

    /// Total number of entries (including duplicates across vault items).
    pub fn len(&self) -> usize {
        self.entries.values().map(|group| group.entries.len()).sum()
    }

    /// Number of unique fingerprints.
    pub fn unique_count(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Build a [`KeyEntry`] from a parsed [`PrivateKey`] and vault item metadata.
///
/// Returns `None` if the public key cannot be serialised to OpenSSH format.
#[allow(clippy::too_many_arguments)]
pub fn build_entry(
    private_key: PrivateKey,
    item_id: String,
    item_name: String,
    provider_id: String,
    ssh_hosts: Vec<String>,
    signing_principals: Vec<String>,
    ssh_user: Option<String>,
    require_confirm: bool,
    revision_date: Option<SystemTime>,
) -> Option<KeyEntry> {
    let public_key = private_key.public_key();
    let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();
    let public_key_openssh = public_key.to_openssh().ok()?;

    Some(KeyEntry {
        item_id,
        item_name,
        provider_id,
        private_key,
        fingerprint,
        public_key_openssh,
        ssh_hosts,
        signing_principals,
        ssh_user,
        require_confirm,
        revision_date,
    })
}
