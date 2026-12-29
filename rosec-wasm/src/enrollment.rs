//! Persistent ownership of local enrollments and recovery of provider detach.
use std::borrow::Cow;
use std::fs::{self, File, TryLockError};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rosec_core::ProviderError;
use rosec_core::config::{Config, ProviderEntry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cache::{self, login_slot};
mod cache_policy;
mod startup_policy;
use crate::policy::PluginPolicy;
use cache_policy::{Revocations, preserve_orphan_revocation};
pub use cache_policy::{record_cache_revocations, record_cache_revocations_with_policies};
pub use startup_policy::prepare_daemon_cache_policy;

#[derive(Debug, thiserror::Error)]
#[error("cannot identify the provider enrollment: {cause}")]
pub struct EnrollmentUnavailable {
    binding: [u8; 32],
    cause: anyhow::Error,
}

impl EnrollmentUnavailable {
    /// Called only while the configuration for the failed instance is unchanged.
    pub fn ready_to_retry(&self, path: &Path, entry: &ProviderEntry) -> bool {
        EnrollmentState::open(path, entry, self.binding).is_ok()
    }
}

pub(crate) enum EnrollmentState {
    Ready(Enrollment),
    OnlineOnly(LogoutReceipt),
}

impl EnrollmentState {
    pub(crate) fn open(
        path: &Path,
        entry: &ProviderEntry,
        binding: [u8; 32],
    ) -> Result<Self, EnrollmentUnavailable> {
        match Enrollment::attach(path, &entry.id, binding, entry) {
            Ok(owner) => Ok(Self::Ready(owner)),
            Err(cause) if crate::login_slot_policy::registration_field(&entry.kind).is_some() => {
                Err(EnrollmentUnavailable { binding, cause })
            }
            Err(error) => {
                let receipt = Enrollment::validate_entry(path, entry)
                    .and_then(|()| {
                        LogoutReceipt::for_degraded(
                            path,
                            &entry.id,
                            Enrollment::scope(path, binding)?,
                        )
                    })
                    .map_err(|cause| EnrollmentUnavailable { binding, cause })?;
                tracing::warn!(provider = %entry.id, %error, "enrollment storage unavailable; using online authentication only");
                Ok(Self::OnlineOnly(receipt))
            }
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Enrollment {
    directory: PathBuf,
    record_name: String,
    logout: LogoutReceipt,
    pub(crate) storage_id: String,
    pub(crate) cache_id: String,
    live_credential: bool,
    /// Proton can confirm lost vault access independently of a rejected PAT.
    fence_primary_snapshot: bool,
    /// Set when this instance attaches before the revoked files can be removed.
    pub(crate) cache_cleanup_pending: bool,
    pub(crate) binding: [u8; 32],
}

#[derive(Clone, Debug)]
pub(crate) struct LogoutReceipt {
    path: PathBuf,
    owner_path: PathBuf,
    pub(crate) binding: [u8; 32],
    id: u128,
    identity: String,
}

#[derive(Serialize, Deserialize)]
struct LogoutRecord {
    #[serde(default)]
    binding: Option<[u8; 32]>,
    id: u128,
    owner: Option<u128>,
    #[serde(default)]
    epoch: Option<u128>,
}

impl LogoutReceipt {
    fn path(dir: &Path, record: &str) -> Result<PathBuf> {
        Ok(cache::data_directory()?
            .join("logout")
            .join(dir.file_name().context("missing configuration scope")?)
            .join(format!("{record}.json")))
    }

    pub(crate) fn for_degraded(config: &Path, provider: &str, binding: [u8; 32]) -> Result<Self> {
        let dir = directory(config)?;
        let record_name = record_name(provider);
        let path = Self::path(&dir, &record_name)?;
        let owner_path = dir.join(format!("{record_name}.owner"));
        let record = Self::resolve(&path, &owner_path, binding)?;
        ensure!(
            record.binding == Some(binding),
            "logout record belongs to a different or unknown account"
        );
        Ok(Self::new(path, owner_path, binding, record.id))
    }

    pub(crate) fn current_guard(&self) -> Result<File, ProviderError> {
        // Detach takes both locks. Degraded operation can use whichever record is accessible.
        let guard =
            read_lock(self.path.parent().context("missing logout directory")?).or_else(|_| {
                read_lock(
                    self.owner_path
                        .parent()
                        .context("missing enrollment directory")?,
                )
            })?;
        if self
            .owner_path
            .with_extension("detach")
            .try_exists()
            .unwrap_or(false)
        {
            return Err(ProviderError::Locked);
        }
        let record = Self::resolve(&self.path, &self.owner_path, self.binding)?;
        if record.binding != Some(self.binding) || record.id != self.id {
            return Err(ProviderError::Locked);
        }
        Ok(guard)
    }

    fn resolve(path: &Path, owner_path: &Path, binding: [u8; 32]) -> Result<LogoutRecord> {
        if let Some(record) = read_record(path)? {
            return Ok(record);
        }
        // Recover the identity from the owner, but never its previous authorization epoch.
        ensure!(
            !owner_path.with_extension("detach").try_exists()?,
            "provider detach is pending"
        );
        let owner = read_record::<Owner>(owner_path)?
            .filter(|owner| owner.binding == binding)
            .context(
                "cannot identify the provider enrollment; restore access to its enrollment data",
            )?;
        Ok(LogoutRecord {
            binding: Some(binding),
            id: owner.logout_id.unwrap_or(owner.nonce),
            owner: Some(owner.nonce),
            epoch: None,
        })
    }

    fn new(path: PathBuf, owner_path: PathBuf, binding: [u8; 32], id: u128) -> Self {
        let identity = format!("{}:{id:032x}", hex(&binding));
        Self {
            path,
            owner_path,
            binding,
            id,
            identity,
        }
    }

    fn attach(dir: &Path, record_name: &str, owner: &mut Owner) -> Result<Self> {
        let path = Self::path(dir, record_name)?;
        let _guard = lock(path.parent().context("missing account directory")?)?;
        let current = read_record::<LogoutRecord>(&path)?;
        let id = match &current {
            Some(record)
                if record.binding == Some(owner.binding)
                    && (record.owner.is_none() || record.owner == Some(owner.nonce)) =>
            {
                record.id
            }
            Some(_) => rand::random(),
            None => owner.logout_id.unwrap_or(owner.nonce),
        };
        // A live receipt without its owner indicates lost storage. Commit the
        // chosen identity first so an interrupted initial attach can retry.
        let owner_path = dir.join(format!("{record_name}.owner"));
        if owner.logout_id != Some(id) {
            owner.logout_id = Some(id);
            write_record(&owner_path, owner)?;
        }
        if !current.is_some_and(|r| {
            r.binding == Some(owner.binding)
                && r.id == id
                && r.owner == Some(owner.nonce)
                && r.epoch.is_some()
        }) {
            // Never import a cached epoch when creating, repairing or upgrading this record.
            write_record(
                &path,
                &LogoutRecord {
                    binding: Some(owner.binding),
                    id,
                    owner: Some(owner.nonce),
                    epoch: Some(rand::random()),
                },
            )?;
        }
        Ok(Self::new(path, owner_path, owner.binding, id))
    }

    fn retire(dir: &Path, record_name: &str, binding: Option<[u8; 32]>) -> Result<()> {
        let path = Self::path(dir, record_name)?;
        let _guard = lock(path.parent().context("missing account directory")?)?;
        write_record(
            &path,
            &LogoutRecord {
                binding,
                id: rand::random(),
                owner: None,
                epoch: None,
            },
        )?;
        Ok(())
    }
}

impl rosec_core::LogoutEnrollment for LogoutReceipt {
    fn identity(&self) -> &str {
        &self.identity
    }

    fn revoke_local_unlock(&self) -> Result<(), ProviderError> {
        let _guard = lock(self.path.parent().context("missing account directory")?)?;
        let mut record = Self::resolve(&self.path, &self.owner_path, self.binding)?;
        if record.binding == Some(self.binding) && record.id == self.id {
            record.epoch = Some(rand::random());
            write_record(&self.path, &record)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct HardwareSlot {
    pub(crate) credential: rosec_core::HardwareCredential,
    pub(crate) wrapper: login_slot::LoginSlot,
}

impl HardwareSlot {
    pub(crate) fn binding(
        provider: &[u8; 32],
        credential: &rosec_core::HardwareCredential,
    ) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"rosec-cache-hardware-slot-v1");
        hash.update(provider);
        hash.update(credential.salt);
        hash.update(&credential.credential_id);
        hash.finalize().into()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registration: Option<crate::wasm_cred::RegisteredToken>,
    binding: [u8; 32],
    configured: [u8; 32],
    nonce: u128,
    #[serde(default)]
    logout_id: Option<u128>,
    #[serde(default)]
    revision: u64,
    // Earliest grant revision connected to this one solely by confirmed session checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmed_since: Option<u64>,
    #[serde(default)]
    active_epoch: Option<u128>,
    #[serde(default)]
    active_tag: Option<[u8; 32]>,
    // Revocation can erase the wrapper. Remember only whether recovery should be offered.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    password_recovery: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hardware: Vec<HardwareSlot>,
    #[serde(default)]
    snapshot_key: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    offline_cache_disabled: bool,
    /// Fail closed across restart or uncertain remote authorization. A known
    /// temporary error restores the prior state. A new online snapshot can
    /// lift an authoritative denial only after its encrypted bytes commit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    snapshot_suspended: bool,
    /// A definitively rejected refresh grant blocks all local restores until password sign-in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    refresh_rejected: bool,
}

pub(crate) enum SnapshotRevision<'a> {
    Authenticated(&'a mut u64),
    Sync(u64),
}

pub(crate) enum SessionCheckOutcome {
    Confirmed,
    Unconfirmed,
    RefreshRejected,
}

pub(crate) struct SessionCheck {
    revision: u64,
    previous_grant_floor: u64,
    previous_snapshot_suspended: bool,
    previous_epoch: Option<u128>,
    previous_tag: Option<[u8; 32]>,
    hardware: Vec<HardwareSlot>,
}

impl Owner {
    fn accepts_grant(&self, revision: u64) -> bool {
        (self.confirmed_since.unwrap_or(self.revision)..=self.revision).contains(&revision)
    }

    fn advance_revision(&mut self) -> Result<(), ProviderError> {
        self.revision = self.revision.checked_add(1).ok_or(ProviderError::Locked)?;
        self.confirmed_since = None;
        Ok(())
    }

    fn storage_id(&self) -> String {
        format!("scoped:{:032x}", self.nonce)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Serialize, Deserialize)]
enum Removal {
    Explicit([u8; 32]),
    ExplicitV2([u8; 32]),
    Forgotten,
}

impl Removal {
    fn matches(&self, entry: &ProviderEntry) -> Result<bool> {
        match self {
            Self::Explicit(expected) => {
                // Original journals used true for omitted offline_cache on every provider.
                let mut settings = serde_json::to_value(entry)?;
                if settings.get("offline_cache").is_none() {
                    settings["offline_cache"] = true.into();
                }
                Ok(hash_settings(settings)? == *expected)
            }
            Self::ExplicitV2(expected) => Ok(target(entry)? == *expected),
            Self::Forgotten => Ok(false),
        }
    }
}

/// Retain existing filenames. The hash prefix is outside the legacy ID alphabet.
fn record_name(id: &str) -> Cow<'_, str> {
    if cache::fits_legacy_filename(id, ".detach") {
        Cow::Borrowed(id)
    } else {
        Cow::Owned(format!("~{}", hex(&Sha256::digest(id.as_bytes()))))
    }
}

fn entry_for_record<'a>(config: &'a Config, name: &str) -> Option<&'a ProviderEntry> {
    config
        .provider
        .iter()
        .find(|entry| record_name(&entry.id) == name)
}

fn directory(config_path: &Path) -> Result<PathBuf> {
    let digest = rosec_core::config_load::root_path_key(config_path)?;
    Ok(cache::data_directory()?
        .join("enrollments")
        .join(hex(&digest)))
}

fn lock(dir: &Path) -> Result<File> {
    if !dir.is_dir() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let file = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join(".lock"))?;
    file.lock()?;
    Ok(file)
}

fn enrollment_lock_error(error: TryLockError) -> ProviderError {
    ProviderError::Unavailable(format!("Provider enrollment is being updated: {error}"))
}

fn read_lock(dir: &Path) -> Result<File, ProviderError> {
    let lock = File::open(dir.join(".lock")).map_err(anyhow::Error::from)?;
    lock.try_lock_shared().map_err(enrollment_lock_error)?;
    Ok(lock)
}

fn record_size_limit(path: &Path) -> u64 {
    // An owner can hold several wrapped keys, each with a public CTAP credential ID.
    if path.extension().is_some_and(|ext| ext == "owner") {
        256 * 1024
    } else {
        8192
    }
}

fn stage_record(path: &Path, value: &impl Serialize) -> Result<tempfile::NamedTempFile> {
    let parent = path.parent().context("missing enrollment directory")?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut temp, value)?;
    ensure!(
        temp.as_file().metadata()?.len() <= record_size_limit(path),
        "Enrollment record exceeds its size limit"
    );
    temp.flush()?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

fn write_record(path: &Path, value: &impl Serialize) -> Result<()> {
    stage_record(path, value)?.persist(path)?;
    sync_record_directory(path.parent().context("missing enrollment directory")?)
}

fn sync_record_directory(parent: &Path) -> Result<()> {
    for ancestor in parent.ancestors().take(4) {
        File::open(ancestor)?.sync_all()?;
    }
    Ok(())
}

fn read_record<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match crate::bounded_file::read(path, record_size_limit(path)) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn unlink(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => (),
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    File::open(path.parent().context("missing enrollment directory")?)?.sync_all()?;
    Ok(())
}

fn target(entry: &ProviderEntry) -> Result<[u8; 32]> {
    hash_settings(entry.effective_settings()?)
}

fn hash_settings(mut value: serde_json::Value) -> Result<[u8; 32]> {
    value.sort_all_objects();
    Ok(Sha256::digest(serde_json::to_vec(&value)?).into())
}

fn cleanup_owner(dir: &Path, record: &str, eligible_id: Option<&str>) -> Result<()> {
    let path = dir.join(format!("{record}.owner"));
    if let Some(owner) = read_record::<Owner>(&path)? {
        let store = owner.storage_id();
        if owner.offline_cache_disabled
            || path.with_extension("revoke").try_exists()?
            || Revocations::load(dir)?.contains(&owner.binding)
        {
            cache::delete_cache_file(&format!("scoped:{}", hex(&owner.binding)))?;
        }
        login_slot::delete(&store)?;
        crate::auth_cache::clear(&store)?;
        unlink(&dir.join(format!("{record}.sync")))?;
        LogoutReceipt::retire(dir, record, Some(owner.binding))?;
        unlink(&path.with_extension("revoke"))?;
        unlink(&path)?;
    } else if let Some(id) = eligible_id {
        preserve_orphan_revocation(dir, record, id, None)?;
        LogoutReceipt::retire(dir, record, None)?;
    }
    Ok(())
}

enum CacheCleanup {
    Complete,
    Deferred(anyhow::Error),
}

/// The caller holds the enrollment directory lock. Once the owner records the
/// revocation, online authentication can continue while unlink is retried.
fn apply_cache_policy(
    path: &Path,
    owner: &mut Owner,
    id: &str,
    enabled: bool,
) -> Result<CacheCleanup> {
    let marker = path.with_extension("revoke");
    let dir = path.parent().context("missing enrollment directory")?;
    let mut batch = Revocations::load(dir)?;
    if !owner.offline_cache_disabled
        && (!enabled || batch.contains(&owner.binding) || marker.try_exists()?)
    {
        batch.record(dir, &owner.binding, id, Some(owner.nonce))?;
        owner.offline_cache_disabled = true;
        owner.password_recovery = false;
        owner.active_epoch = None;
        owner.active_tag = None;
        owner.hardware.clear();
        owner.snapshot_key = None;
        owner.advance_revision()?;
        write_record(path, owner)?;
    }
    if owner.offline_cache_disabled {
        let slot = login_slot::delete(&owner.storage_id());
        let snapshot = cache::delete_cache_file(&format!("scoped:{}", hex(&owner.binding)));
        if let Err(error) = slot.and(snapshot) {
            return Ok(CacheCleanup::Deferred(error.into()));
        }
        if let Err(error) = batch.acknowledge(dir, owner) {
            return Ok(CacheCleanup::Deferred(error));
        }
        if enabled {
            if let Err(error) = unlink(&marker) {
                return Ok(CacheCleanup::Deferred(error));
            }
            owner.offline_cache_disabled = false;
            owner.advance_revision()?;
            write_record(path, owner)?;
        }
    }
    Ok(CacheCleanup::Complete)
}

fn forget(dir: &Path, record: &str) -> Result<()> {
    let journal = dir.join(format!("{record}.detach"));
    write_record(&journal, &Removal::Forgotten)?;
    cleanup_owner(dir, record, None)?;
    unlink(&journal)
}

impl Enrollment {
    pub(crate) fn scope(config_path: &Path, binding: [u8; 32]) -> Result<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(
            std::path::absolute(config_path)?
                .as_os_str()
                .as_encoded_bytes(),
        );
        hash.update(binding);
        Ok(hash.finalize().into())
    }

    fn epoch(&self, owner: &Owner) -> Result<Option<u128>, ProviderError> {
        Ok(read_record::<LogoutRecord>(&self.logout.path)?
            .filter(|r| {
                r.binding == Some(self.binding)
                    && r.id == self.logout.id
                    && r.owner == Some(owner.nonce)
            })
            .and_then(|r| r.epoch))
    }

    pub(crate) fn registration(
        &self,
    ) -> Result<Option<crate::wasm_cred::RegisteredToken>, ProviderError> {
        Ok(self.current_owner()?.registration)
    }

    pub(crate) fn legacy_import_allowed(&self) -> Result<bool, ProviderError> {
        let owner = self.current_owner()?;
        // The first owner creates its own logout receipt. Retirement gives every successor a different ID.
        Ok(owner.registration.is_none()
            && owner.logout_id == Some(owner.nonce)
            && self.logout.id == owner.nonce)
    }

    fn clean_retired_slot(&self) {
        if let Err(error) = login_slot::delete(&self.storage_id) {
            tracing::warn!(record = %self.record_name, %error, "obsolete login-password wrapper is inactive; file cleanup deferred");
        }
    }

    pub(crate) fn login_slot(
        &self,
        binding: &[u8; 32],
    ) -> Result<Option<login_slot::LoginSlot>, ProviderError> {
        let _guard = self.current_guard()?;
        let owner = self.current_owner()?;
        if owner.offline_cache_disabled
            || (owner.active_tag.is_none()
                && (owner.active_epoch.is_some() || owner.snapshot_key.is_none()))
        {
            return Ok(None);
        }
        Ok(login_slot::load(&self.storage_id, binding)?.filter(|slot| {
            owner.snapshot_key.is_none_or(|key| key == slot.key_id)
                && owner.active_tag.is_none_or(|tag| tag == slot.tag)
        }))
    }

    pub(crate) fn stored_hardware(&self) -> Result<(Vec<HardwareSlot>, bool), ProviderError> {
        let _guard = self.current_guard()?;
        let owner = self.current_owner()?;
        let suspended = owner.offline_cache_disabled
            || owner.refresh_rejected
            || owner.active_epoch.is_none()
            || owner.active_epoch != self.epoch(&owner)?
            || login_slot::has_suspension_marker(&self.storage_id)?;
        Ok((owner.hardware, suspended))
    }

    pub(crate) fn hardware_slots(&self) -> Result<Vec<HardwareSlot>, ProviderError> {
        let (slots, suspended) = self.stored_hardware()?;
        Ok(if suspended { Vec::new() } else { slots })
    }

    pub(crate) fn save_hardware(
        &self,
        revision: u64,
        epoch: u128,
        slot: HardwareSlot,
    ) -> Result<(), ProviderError> {
        let _guard = lock(&self.directory)?;
        let mut owner = self.current_owner()?;
        if owner.offline_cache_disabled
            || owner.snapshot_suspended
            || owner.refresh_rejected
            || self.epoch(&owner)? != Some(epoch)
            || !owner.accepts_grant(revision)
            || owner.snapshot_key != Some(slot.wrapper.key_id)
        {
            return Err(ProviderError::Locked);
        }
        if login_slot::has_suspension_marker(&self.storage_id)? {
            // A legacy marker covers every local unlock method. Fence the old
            // grants on disk before deleting their password wrapper and markers.
            self.suspend_owner(&mut owner)?;
            login_slot::delete(&self.storage_id)?;
        }
        if owner.active_epoch != Some(epoch) {
            owner.password_recovery |= owner.active_tag.is_some();
            owner.active_tag = None;
            owner.hardware.clear();
        }
        if owner.hardware.iter().any(|s| {
            s.wrapper.label == slot.wrapper.label
                || s.credential.credential_id == slot.credential.credential_id
        }) {
            return Err(ProviderError::InvalidInput(
                "A security key with that label or credential is already enrolled".into(),
            ));
        }
        owner.hardware.push(slot);
        owner.active_epoch = Some(epoch);
        owner.advance_revision()?;
        self.write_owner(&owner)
    }

    pub(crate) fn remove_hardware(
        &self,
        revision: u64,
        epoch: u128,
        id: &str,
    ) -> Result<(), ProviderError> {
        let _guard = lock(&self.directory)?;
        let mut owner = self.current_owner()?;
        if !owner.accepts_grant(revision) || self.epoch(&owner)? != Some(epoch) {
            return Err(ProviderError::Locked);
        }
        let index = owner
            .hardware
            .iter()
            .position(|slot| slot.wrapper.id == id)
            .ok_or(ProviderError::NotFound)?;
        owner.hardware.remove(index);
        if owner.hardware.is_empty() && owner.active_tag.is_none() {
            owner.active_epoch = None;
        }
        owner.advance_revision()?;
        self.write_owner(&owner)
    }

    pub(crate) fn replace_registration(
        &self,
        expected: u64,
        registration: crate::wasm_cred::RegisteredToken,
    ) -> Result<u64, ProviderError> {
        let _guard = lock(&self.directory)?;
        let mut owner = self.current_owner()?;
        if owner.revision != expected {
            return Err(ProviderError::Locked);
        }
        owner.registration = Some(registration);
        owner.snapshot_key = None;
        self.suspend_owner(&mut owner)?;
        self.clean_retired_slot();
        Ok(owner.revision)
    }

    pub(crate) fn authorization(&self) -> Result<(u64, u128), ProviderError> {
        let _sync = self.sync_guard()?;
        let _guard = lock(&self.directory)?;
        let owner = self.current_owner()?;
        if owner.offline_cache_disabled {
            return Err(ProviderError::Locked);
        }
        let epoch = self.epoch(&owner)?.ok_or(ProviderError::Locked)?;
        Ok((owner.revision, epoch))
    }

    pub(crate) fn require_active(&self, tag: [u8; 32]) -> Result<u128, ProviderError> {
        let owner = self.current_owner()?;
        if !owner.refresh_rejected
            && let Some(epoch) = owner.active_epoch
            && (owner.active_tag == Some(tag)
                || owner.hardware.iter().any(|slot| slot.wrapper.tag == tag))
            && self.epoch(&owner)? == Some(epoch)
        {
            return Ok(epoch);
        }
        Err(ProviderError::LocalUnlockSuspended)
    }

    pub(crate) fn publish_snapshot<T>(
        &self,
        key: [u8; 32],
        revision: SnapshotRevision<'_>,
        publish: impl FnOnce() -> Result<T, ProviderError>,
    ) -> Result<T, ProviderError> {
        let _guard = lock(&self.directory)?;
        let mut owner = self.current_owner()?;
        let fresh_sign_in = matches!(revision, SnapshotRevision::Authenticated(_));
        let expected = match &revision {
            SnapshotRevision::Authenticated(value) => **value,
            SnapshotRevision::Sync(value) => *value,
        };
        if owner.offline_cache_disabled || owner.revision != expected {
            return Err(ProviderError::Locked);
        }
        if owner.snapshot_key != Some(key) {
            let same_legacy_key = owner.snapshot_key.is_none()
                && owner.active_tag.is_some()
                && login_slot::load(&self.storage_id, &self.binding).is_ok_and(|slot| {
                    slot.is_some_and(|s| s.key_id == key && Some(s.tag) == owner.active_tag)
                });
            if matches!(revision, SnapshotRevision::Sync(_)) && !same_legacy_key {
                return Err(ProviderError::Locked);
            }
            // Commit the new key identity before publishing bytes or removing the old wrapper.
            owner.snapshot_key = Some(key);
            if same_legacy_key {
                self.write_owner(&owner)?;
            } else {
                self.suspend_owner(&mut owner)?;
                self.clean_retired_slot();
            }
            if let SnapshotRevision::Authenticated(rev) = revision {
                *rev = owner.revision;
            }
        }
        let value = publish()?;
        if owner.snapshot_suspended || (owner.refresh_rejected && fresh_sign_in) {
            owner.snapshot_suspended = false;
            if fresh_sign_in {
                owner.refresh_rejected = false;
            }
            self.write_owner(&owner)?;
        }
        Ok(value)
    }

    pub(crate) fn save_slot(
        &self,
        revision: u64,
        epoch: u128,
        slot: login_slot::LoginSlot,
    ) -> Result<(), ProviderError> {
        self.activate(revision, epoch, slot.key_id, slot.tag, || {
            login_slot::save(&self.storage_id, self.binding, slot)
        })
    }

    fn activate(
        &self,
        revision: u64,
        epoch: u128,
        key_id: [u8; 32],
        tag: [u8; 32],
        save: impl FnOnce() -> Result<(), ProviderError>,
    ) -> Result<(), ProviderError> {
        let _guard = lock(&self.directory)?;
        let mut owner = self.current_owner()?;
        if owner.offline_cache_disabled
            || self.epoch(&owner)? != Some(epoch)
            || !owner.accepts_grant(revision)
            || owner.snapshot_key.is_some_and(|key| key != key_id)
        {
            return Err(ProviderError::Locked);
        }
        // Fence the old and staged login wrapper before writing it. Other
        // credentials bound to this epoch remain usable even if the write fails.
        if owner.active_epoch != Some(epoch) || login_slot::has_suspension_marker(&self.storage_id)?
        {
            owner.hardware.clear();
        }
        // A failed replacement must not look like a deliberate removal to PAM.
        owner.password_recovery |= owner.active_tag.is_some();
        owner.active_tag = None;
        owner.active_epoch = (!owner.hardware.is_empty()).then_some(epoch);
        owner.advance_revision()?;
        self.write_owner(&owner)?;
        save()?;
        owner.active_epoch = Some(epoch);
        owner.active_tag = Some(tag);
        owner.password_recovery = false;
        self.write_owner(&owner)?;
        self.require_active(tag)?;
        Ok(())
    }

    pub(crate) fn begin_session_check(
        &self,
        authenticated_revision: Option<&mut u64>,
    ) -> Result<SessionCheck, ProviderError> {
        let _guard = lock(&self.directory)?;
        let mut owner = self.current_owner()?;
        if authenticated_revision
            .as_deref()
            .is_some_and(|rev| *rev != owner.revision)
        {
            return Err(ProviderError::Locked);
        }
        let previous_grant_floor = owner.confirmed_since.unwrap_or(owner.revision);
        let previous_snapshot_suspended = owner.snapshot_suspended;
        if self.fence_primary_snapshot && !owner.offline_cache_disabled {
            owner.snapshot_suspended = true;
        }
        let previous_epoch = owner.active_epoch;
        let previous_tag = owner.active_tag;
        let hardware = std::mem::take(&mut owner.hardware);
        // A durably disabled owner with no active slot already fences offline unlock.
        if !owner.offline_cache_disabled || previous_epoch.is_some() || previous_tag.is_some() {
            self.suspend_owner(&mut owner)?;
        }
        if let Some(revision) = authenticated_revision {
            *revision = owner.revision;
        }
        Ok(SessionCheck {
            revision: owner.revision,
            previous_grant_floor,
            previous_snapshot_suspended,
            previous_epoch,
            previous_tag,
            hardware,
        })
    }

    pub(crate) fn finish_session_check(
        &self,
        check: SessionCheck,
        outcome: SessionCheckOutcome,
    ) -> Result<(), ProviderError> {
        let _guard = lock(&self.directory)?;
        let mut owner = self.current_owner()?;
        let confirmed = matches!(outcome, SessionCheckOutcome::Confirmed);
        let refresh_rejected = matches!(outcome, SessionCheckOutcome::RefreshRejected);
        if owner.revision == check.revision
            && (refresh_rejected
                || check.previous_snapshot_suspended != owner.snapshot_suspended
                || check.previous_tag.is_some()
                || !check.hardware.is_empty()
                || (confirmed && check.previous_grant_floor < owner.revision))
        {
            if confirmed {
                owner.confirmed_since = Some(check.previous_grant_floor);
            }
            owner.refresh_rejected |= refresh_rejected;
            owner.snapshot_suspended = check.previous_snapshot_suspended;
            owner.active_epoch = check.previous_epoch;
            owner.active_tag = check.previous_tag;
            if owner.active_tag.is_some() {
                owner.password_recovery = false;
            }
            owner.hardware = check.hardware;
            self.write_owner(&owner)?;
        }
        Ok(())
    }

    pub(crate) fn revoke(&self) -> Result<Option<u64>, ProviderError> {
        match self.revoke_owner() {
            Ok(revision) => Ok(revision),
            Err(error) => {
                tracing::warn!(record = %self.record_name, %error, "revoking through the independent account epoch");
                rosec_core::LogoutEnrollment::revoke_local_unlock(&self.logout)?;
                Ok(None)
            }
        }
    }

    fn revoke_owner(&self) -> Result<Option<u64>, ProviderError> {
        let _guard = lock(&self.directory)?;
        let path = self.directory.join(format!("{}.owner", self.record_name));
        let mut owner = read_record::<Owner>(&path)?.context("enrollment owner is unavailable")?;
        if owner.storage_id() != self.storage_id || self.detach_pending()? {
            return Ok(None);
        }
        self.suspend_owner(&mut owner)?;
        rosec_core::LogoutEnrollment::revoke_local_unlock(&self.logout)?;
        Ok(Some(owner.revision))
    }

    pub(crate) fn cleanup_revoked(&self, revision: u64) -> Result<(), ProviderError> {
        let _guard = lock(&self.directory)?;
        let owner = self.current_owner()?;
        if owner.revision == revision
            && owner.active_epoch.is_none()
            && !login_slot::binding_changed(&self.storage_id, &self.binding)?
        {
            login_slot::delete(&self.storage_id)?;
        }
        Ok(())
    }

    fn write_owner(&self, owner: &Owner) -> Result<(), ProviderError> {
        Ok(write_record(
            &self.directory.join(format!("{}.owner", self.record_name)),
            owner,
        )?)
    }

    pub(crate) fn recovery_without_wrapper(
        &self,
    ) -> Result<rosec_core::LoginPasswordRecovery, ProviderError> {
        use rosec_core::LoginPasswordRecovery;
        // A replacement temporarily clears the tag while holding the write lock.
        let _guard = read_lock(&self.directory)?;
        let owner = self.current_owner()?;
        Ok(if owner.offline_cache_disabled {
            LoginPasswordRecovery::None
        } else if owner.active_tag.is_some() || owner.password_recovery {
            // An absent or mismatched wrapper cannot authorize local access,
            // but its loss must not switch PAM to the primary password.
            LoginPasswordRecovery::Enrolled("pam".into())
        } else if owner.snapshot_suspended || login_slot::has_suspension_marker(&self.storage_id)? {
            LoginPasswordRecovery::UnknownSuspended
        } else {
            LoginPasswordRecovery::None
        })
    }

    fn suspend_owner(&self, owner: &mut Owner) -> Result<(), ProviderError> {
        owner.password_recovery |= owner.active_tag.is_some();
        owner.active_epoch = None;
        owner.active_tag = None;
        owner.hardware.clear();
        owner.advance_revision()?;
        self.write_owner(owner)
    }

    pub(crate) fn validate_entry(config_path: &Path, expected: &ProviderEntry) -> Result<()> {
        let journal = directory(config_path)?.join(format!("{}.detach", record_name(&expected.id)));
        ensure!(
            !matches!(journal.try_exists(), Ok(true)),
            "provider detach is pending"
        );
        let config = rosec_core::config_load::load(config_path)?.config;
        let current = config
            .provider
            .iter()
            .find(|entry| entry.id == expected.id)
            .context("provider was removed")?;
        ensure!(
            target(current)? == target(expected)?,
            "provider configuration changed"
        );
        Ok(())
    }

    pub(crate) fn attach(
        config_path: &Path,
        id: &str,
        binding: [u8; 32],
        expected: &ProviderEntry,
    ) -> Result<Self> {
        let record = record_name(id);
        let directory = directory(config_path)?;
        let _lock = lock(&directory)?;
        Self::validate_entry(config_path, expected)?;
        let path = directory.join(format!("{record}.owner"));
        let binding = Self::scope(config_path, binding)?;
        let configured = crate::login_slot_policy::configured_binding(expected)
            .context("unsupported enrollment provider")?;
        let live_credential = crate::login_slot_policy::uses_live_credential(&expected.kind);
        ensure!(
            live_credential || !startup_policy::blocks(&directory, &record, &binding)?,
            "cache policy recovery is pending"
        );
        let mut owner = match read_record::<Owner>(&path)? {
            Some(owner) if owner.binding == binding && owner.configured == configured => owner,
            previous => {
                if previous.is_some() {
                    forget(&directory, &record)?;
                } else {
                    let receipt = cache_policy::live_receipt(&directory, &record)?;
                    // A missing owner can return when its storage is restored.
                    // Only a revoked snapshot may need a replacement to finish cleanup.
                    if receipt.as_ref().is_some_and(|r| r.binding == Some(binding)) {
                        ensure!(
                            !live_credential
                                && (Revocations::load(&directory)?.contains(&binding)
                                    || path.with_extension("revoke").try_exists()?),
                            "enrollment owner is missing; restore the enrollment directory"
                        );
                    }
                    if !live_credential
                        || receipt.is_some()
                        || path.with_extension("revoke").try_exists()?
                    {
                        preserve_orphan_revocation(
                            &directory,
                            &record,
                            id,
                            (!live_credential && !expected.offline_cache_enabled())
                                .then_some(binding),
                        )?;
                    }
                }
                Owner {
                    registration: None,
                    binding,
                    configured,
                    nonce: rand::random(),
                    revision: 0,
                    confirmed_since: None,
                    active_epoch: None,
                    active_tag: None,
                    password_recovery: false,
                    hardware: Vec::new(),
                    snapshot_key: None,
                    offline_cache_disabled: false,
                    snapshot_suspended: false,
                    refresh_rejected: false,
                    logout_id: None,
                }
            }
        };
        let logout = LogoutReceipt::attach(&directory, &record, &mut owner)?;
        if !live_credential
            && let CacheCleanup::Deferred(error) =
                apply_cache_policy(&path, &mut owner, id, expected.offline_cache_enabled())?
        {
            tracing::warn!(%error, "offline cache revoked; cleanup deferred");
        }
        Ok(Self {
            directory,
            record_name: record.into_owned(),
            logout,
            storage_id: owner.storage_id(),
            live_credential,
            fence_primary_snapshot: expected.kind == "protonpass",
            cache_id: format!("scoped:{}", hex(&binding)),
            cache_cleanup_pending: expected.offline_cache_enabled() && owner.offline_cache_disabled,
            binding,
        })
    }

    pub(crate) fn current_guard(&self) -> Result<File, rosec_core::ProviderError> {
        let lock = read_lock(&self.directory)?;
        self.current_owner()?;
        Ok(lock)
    }

    /// A live database can still verify its own factors when the enrollment
    /// tree is offline. Never use the receipt to override a missing, replaced
    /// or revoked owner in a mounted tree, or to authorize a slot operation.
    pub(crate) fn live_fallback(&self) -> Option<&LogoutReceipt> {
        (!self.directory.is_dir()).then_some(&self.logout)
    }

    fn current_owner(&self) -> Result<Owner, ProviderError> {
        let path = self.directory.join(format!("{}.owner", self.record_name));
        let owner = read_record::<Owner>(&path)?
            .filter(|owner| owner.storage_id() == self.storage_id)
            .ok_or(ProviderError::Locked)?;
        if self.detach_pending()? {
            return Err(ProviderError::Locked);
        }
        if self.live_credential {
            return Ok(owner);
        }
        if startup_policy::blocks(&self.directory, &self.record_name, &owner.binding)?
            || (!owner.offline_cache_disabled
                && (Revocations::load(&self.directory)?.contains(&owner.binding)
                    || path
                        .with_extension("revoke")
                        .try_exists()
                        .map_err(anyhow::Error::from)?))
        {
            return Err(ProviderError::Locked);
        }
        Ok(owner)
    }

    pub(crate) fn require_cache_enabled(&self) -> Result<(), ProviderError> {
        if self.current_owner()?.offline_cache_disabled {
            return Err(ProviderError::NotSupported);
        }
        Ok(())
    }

    pub(crate) fn refresh_rejected(&self) -> Result<bool, ProviderError> {
        Ok(self.current_owner()?.refresh_rejected)
    }

    pub(crate) fn require_snapshot_access(&self) -> Result<(), ProviderError> {
        let owner = self.current_owner()?;
        if owner.offline_cache_disabled {
            return Err(ProviderError::NotSupported);
        }
        if owner.snapshot_suspended || owner.refresh_rejected {
            return Err(ProviderError::LocalUnlockSuspended);
        }
        Ok(())
    }

    fn detach_pending(&self) -> Result<bool, ProviderError> {
        Ok(self
            .directory
            .join(format!("{}.detach", self.record_name))
            .try_exists()
            .map_err(anyhow::Error::from)?)
    }

    /// Only one daemon may own the pending session check for this provider.
    pub(crate) fn sync_guard(&self) -> Result<File, ProviderError> {
        let _current = self.current_guard()?;
        Self::scope_sync_guard(&self.binding)
    }

    /// A parallel refresh may be publishing a different account's snapshot.
    /// Wait briefly for the shared configuration, but never queue another
    /// session check for the same account.
    pub(crate) async fn refresh_guard(&self) -> Result<File, ProviderError> {
        let lock = File::open(self.directory.join(".lock")).map_err(anyhow::Error::from)?;
        let started = tokio::time::Instant::now();
        loop {
            match lock.try_lock_shared() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if started.elapsed() < Duration::from_secs(1) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => return Err(enrollment_lock_error(error)),
            }
        }
        self.current_owner()?;
        Self::scope_sync_guard(&self.binding)
    }

    pub(crate) fn scope_sync_guard(binding: &[u8; 32]) -> Result<File, ProviderError> {
        let path =
            cache::store_file_path(&format!("scoped:{}", hex(binding)), cache::StoreKind::Auth)?
                .with_extension("sync");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path.parent().context("missing account directory")?)
            .map_err(anyhow::Error::from)?;
        let file = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(anyhow::Error::from)?;
        file.try_lock().map_err(|error| {
            ProviderError::Unavailable(format!("Provider session check in progress: {error}"))
        })?;
        Ok(file)
    }

    pub(crate) fn revision(&self) -> Result<u64, ProviderError> {
        // Owner records are replaced atomically. Every commit rechecks under the write lock.
        Ok(self.current_owner()?.revision)
    }

    pub(crate) fn check_revision(&self, expected: u64) -> Result<(), ProviderError> {
        if self.revision()? != expected {
            return Err(ProviderError::Locked);
        }
        Ok(())
    }

    pub(crate) fn remove_slot(
        &self,
        expected: u64,
        epoch: Option<u128>,
    ) -> Result<(), ProviderError> {
        let _lock = lock(&self.directory)?;
        let mut owner = self.current_owner()?;
        if !owner.accepts_grant(expected) {
            return Err(ProviderError::Locked);
        }
        if let Some(epoch) = epoch
            && self.epoch(&owner)? != Some(epoch)
        {
            return Err(ProviderError::Locked);
        }
        if login_slot::has_suspension_marker(&self.storage_id)? {
            owner.hardware.clear();
        }
        owner.password_recovery = false;
        owner.active_tag = None;
        if owner.hardware.is_empty() {
            owner.active_epoch = None;
        }
        owner.advance_revision()?;
        self.write_owner(&owner)?;
        login_slot::delete(&self.storage_id)
    }
}

impl rosec_core::LogoutEnrollment for Enrollment {
    fn identity(&self) -> &str {
        self.logout.identity()
    }

    fn revoke_local_unlock(&self) -> Result<(), ProviderError> {
        if let Some(revision) = self.revoke()?
            && let Err(error) = self.cleanup_revoked(revision)
        {
            tracing::warn!(record = %self.record_name, %error, "revoked slot cleanup deferred");
        }
        Ok(())
    }
}

fn finish_detach(
    config_path: &Path,
    dir: &Path,
    record: &str,
    removal: Removal,
) -> Result<Option<ProviderEntry>> {
    let config = rosec_core::config_load::load(config_path)?.config;
    ensure!(config_path.try_exists()?, "config file is missing");
    let current = entry_for_record(&config, record);
    let remove_entry = match current {
        Some(entry) if removal.matches(entry)? => {
            // The journal can outlive a config edit. Verify the entry is still
            // removable from the root before retiring its scoped registration.
            rosec_core::config_edit::check_provider_removable(config_path, entry)?;
            Some(entry)
        }
        _ => None,
    };
    cleanup_owner(
        dir,
        record,
        current
            .filter(|entry| crate::login_slot_policy::configured_binding(entry).is_some())
            .map(|entry| entry.id.as_str()),
    )?;
    let mut removed = None;
    if let Some(current) = remove_entry {
        if current.kind == "bitwarden-pm"
            || crate::login_slot_policy::configured_binding(current).is_none()
        {
            crate::auth_cache::clear_legacy(&current.id)?;
        }
        rosec_core::config_edit::remove_matching_provider(config_path, current)?;
        removed = Some(current.clone());
    }
    if !matches!(removal, Removal::Forgotten) && removed.is_none() {
        let config = config_path.canonicalize()?;
        File::open(config.parent().context("config path has no parent")?)?.sync_all()?;
    }
    unlink(&dir.join(format!("{record}.detach")))?;
    Ok(removed)
}

/// Called with the config present. The journal is the durable revocation point.
pub fn detach(config_path: &Path, id: &str) -> Result<Option<ProviderEntry>> {
    rosec_core::config_edit::recover_detach(config_path)?;
    ensure!(config_path.try_exists()?, "config file is missing");
    let record = record_name(id);
    let dir = directory(config_path)?;
    let _lock = lock(&dir)?;
    let _config_lock = rosec_core::config_edit::lock_config(config_path)?;
    let journal = dir.join(format!("{record}.detach"));
    let expected = match read_record(&journal)? {
        Some(pending) => pending,
        None => {
            let config = rosec_core::config_load::load(config_path)?.config;
            let Some(entry) = config.provider.iter().find(|entry| entry.id == id) else {
                if dir.join(format!("{record}.owner")).try_exists()? {
                    forget(&dir, &record)?;
                }
                return Ok(None);
            };
            rosec_core::config_edit::check_provider_removable(config_path, entry)?;
            let fingerprint = Removal::ExplicitV2(target(entry)?);
            write_record(&journal, &fingerprint)?;
            fingerprint
        }
    };
    finish_detach(config_path, &dir, &record, expected)
}

/// Reconcile only an accepted config. Reflect completed config edits in the caller's copy.
pub fn reconcile(config_path: &Path, config: &mut Config) -> Result<()> {
    let registry = enrollment_registry(config);
    reconcile_with_policies(config_path, config, &|kind| {
        registry.get(kind).map(|p| &p.policy)
    })
}

fn enrollment_registry(config: &Config) -> crate::PluginRegistry {
    if !config.provider.iter().any(|entry| {
        !entry.offline_cache_enabled() && crate::login_slot_policy::has_cache_policy(entry)
    }) {
        return crate::PluginRegistry::default();
    }
    crate::discovery::scan_plugins(
        config.service.wasm_prefer,
        config.service.wasm_verify,
        &config.service.wasm_trusted_key,
    )
}

/// Reconcile using the same discovered policies as the provider loader.
pub fn reconcile_with_policies<'a>(
    config_path: &Path,
    config: &mut Config,
    policy_for: &impl Fn(&str) -> Option<&'a PluginPolicy>,
) -> Result<()> {
    let dir = directory(config_path)?;
    if !dir.try_exists()? || !config_path.try_exists()? {
        return Ok(());
    }
    let _lock = lock(&dir)?;
    let current = rosec_core::config_load::load(config_path)?.config;
    ensure!(
        config_path.try_exists()?
            && serde_json::to_value(&current)? == serde_json::to_value(&*config)?,
        "configuration changed during reload"
    );

    let mut failure = None;
    for entry in fs::read_dir(&dir)? {
        let path = entry?.path();
        if let Err(error) = reconcile_record(config_path, &dir, &path, config, policy_for) {
            tracing::warn!(record = %path.display(), %error, "could not reconcile provider enrollment");
            failure = Some(error);
        }
    }
    Revocations::clean_retired(&dir)?;
    failure.map_or(Ok(()), Err)
}

fn reconcile_record<'a>(
    root: &Path,
    dir: &Path,
    path: &Path,
    config: &mut Config,
    policy_for: &impl Fn(&str) -> Option<&'a PluginPolicy>,
) -> Result<()> {
    let Some(ext @ ("owner" | "detach" | "revoke")) = path.extension().and_then(|ext| ext.to_str())
    else {
        return Ok(());
    };
    let record = path
        .file_stem()
        .and_then(|s| s.to_str())
        .context("invalid enrollment record")?;
    if let Some(digest) = record.strip_prefix('~') {
        ensure!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid enrollment record"
        );
    } else {
        cache::validate_provider_id(record)?;
    }
    if ext == "revoke" {
        if !path.with_extension("owner").try_exists()?
            && let Some(entry) = entry_for_record(config, record)
        {
            preserve_orphan_revocation(dir, record, &entry.id, None)?;
        }
    } else if ext == "detach" {
        if let Some(removal) = read_record(path)? {
            let _config_lock = if !matches!(removal, Removal::Forgotten) {
                Some(rosec_core::config_edit::lock_config(root)?)
            } else {
                None
            };
            if let Some(removed) = finish_detach(root, dir, record, removal)? {
                config.provider.retain(|p| p.id != removed.id);
            }
        }
    } else if !dir.join(format!("{record}.detach")).try_exists()?
        && let Some(mut owner) = read_record::<Owner>(path)?
    {
        let configured = entry_for_record(config, record)
            .and_then(|entry| Some((entry, crate::login_slot_policy::configured_binding(entry)?)));
        let Some((entry, binding)) = configured else {
            return forget(dir, record);
        };
        let live_credential = crate::login_slot_policy::uses_live_credential(&entry.kind);
        if (!live_credential
            && !entry.offline_cache_enabled()
            && owner.binding
                != cache_policy::scoped_snapshot_binding(root, entry, policy_for(&entry.kind))?)
            || owner.configured != binding
        {
            return forget(dir, record);
        }
        // A dormant provider can still have a revocation published before its owner was updated.
        if !live_credential
            && let CacheCleanup::Deferred(error) =
                apply_cache_policy(path, &mut owner, &entry.id, entry.offline_cache_enabled())?
        {
            return Err(error.context("offline cache cleanup is pending"));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn fixture_provider(config: crate::WasmProviderConfig) -> crate::WasmProvider {
    let path = PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap()).join("fixture.toml");
    let text = format!(
        "[[provider]]\nid = '{}'\nkind = 'bitwarden-pm'\n",
        config.id
    );
    fs::write(&path, &text).unwrap();
    let config_entry: Config = toml::from_str(&text).unwrap();
    crate::WasmProvider::new_for_config(config, &path, &config_entry.provider[0]).unwrap()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub(crate) fn fixture_policy(kind: &str) -> Option<&'static PluginPolicy> {
        use std::sync::LazyLock;
        static BITWARDEN: LazyLock<PluginPolicy> = LazyLock::new(|| {
            PluginPolicy::from_toml_bytes(include_bytes!(
                "../../rosec-bitwarden-pm/rosec_bitwarden_pm.wasm.policy.toml"
            ))
            .unwrap()
        });
        static BITWARDEN_SM: LazyLock<PluginPolicy> = LazyLock::new(|| {
            PluginPolicy::from_toml_bytes(include_bytes!(
                "../../rosec-bitwarden-sm/rosec_bitwarden_sm.wasm.policy.toml"
            ))
            .unwrap()
        });
        static PROTON: LazyLock<PluginPolicy> = LazyLock::new(|| {
            PluginPolicy::from_toml_bytes(include_bytes!(
                "../../rosec-protonpass/rosec_protonpass.wasm.policy.toml"
            ))
            .unwrap()
        });
        match kind {
            "bitwarden-pm" => Some(&BITWARDEN),
            "bitwarden-sm" => Some(&BITWARDEN_SM),
            "protonpass" => Some(&PROTON),
            _ => None,
        }
    }
    pub(crate) fn reconcile(path: &Path, cfg: &mut Config) -> Result<()> {
        reconcile_with_policies(path, cfg, &fixture_policy)
    }
    pub(crate) fn record_cache_revocations(path: &Path, cfg: &Config) -> Result<()> {
        record_cache_revocations_with_policies(path, cfg, &fixture_policy)
    }
    const ENTRY: &str =
        "[[provider]]\nid='work'\nkind='bitwarden-pm'\noptions.device_id='fixture'\n";
    const LIVE_ENTRY: &str =
        "[[provider]]\nid='work'\nkind='keepassxc-file'\noptions.path='/fixture.kdbx'\n";

    fn attach(path: &Path) -> Enrollment {
        let config = rosec_core::config_load::load(path).unwrap().config;
        let entry = &config.provider[0];
        let binding = crate::login_slot_policy::configured_binding(entry).unwrap();
        Enrollment::attach(path, "work", binding, entry).unwrap()
    }
    fn reconcile_disk(path: &Path) {
        let mut config = rosec_core::config_load::load(path).unwrap().config;
        reconcile(path, &mut config).unwrap();
    }

    #[test]
    fn refresh_waits_for_another_providers_snapshot_and_rechecks_ownership() {
        use futures_util::FutureExt;

        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            fs::write(
                &path,
                format!("{ENTRY}[[provider]]\nid='other'\nkind='bitwarden-pm'\noptions.device_id='second'\n"),
            )
            .unwrap();
            let first = attach(&path);
            let config = rosec_core::config_load::load(&path).unwrap().config;
            let entry = &config.provider[1];
            let binding = crate::login_slot_policy::configured_binding(entry).unwrap();
            let other = Enrollment::attach(&path, &entry.id, binding, entry).unwrap();
            let _first_sync = first.sync_guard().unwrap();
            let mut revision = first.revision().unwrap();
            let key = [1; 32];
            first
                .publish_snapshot(key, SnapshotRevision::Authenticated(&mut revision), || {
                    Ok(())
                })
                .unwrap();

            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(async {
                    let mut waiting = std::pin::pin!(other.refresh_guard());
                    first
                        .publish_snapshot(key, SnapshotRevision::Sync(revision), || {
                            // Poll during the write, without racing a timer or another thread.
                            assert!(waiting.as_mut().now_or_never().is_none());
                            Ok(())
                        })
                        .unwrap();
                    let guard = waiting.await.unwrap();
                    // The same account must still fail immediately. The config lock
                    // must be free for the exclusive session check.
                    assert!(matches!(
                        other.refresh_guard().now_or_never(),
                        Some(Err(ProviderError::Unavailable(_)))
                    ));
                    let writer = File::open(other.directory.join(".lock")).unwrap();
                    writer.try_lock().unwrap();
                    drop(writer);
                    drop(guard);

                    let mut retired = std::pin::pin!(other.refresh_guard());
                    let writer = lock(&first.directory).unwrap();
                    assert!(retired.as_mut().now_or_never().is_none());
                    drop(writer);
                    detach(&path, &entry.id).unwrap();
                    assert!(matches!(retired.await, Err(ProviderError::Locked)));
                });
        });
    }

    #[test]
    fn provider_ids_survive_attach_reconcile_and_detach_without_aliasing() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            let mut entries = String::new();
            let long_id = "account".repeat(40);
            let ids = ["work.personal", "work_personal", "../work", &long_id];
            for (index, id) in ids.iter().enumerate() {
                let kind = ["bitwarden-pm", "protonpass"][index % 2];
                entries.push_str(&format!(
                    "[[provider]]\nid='{id}'\nkind='{kind}'\noffline_cache=false\noptions.device_id='fixture'\n"
                ));
            }
            fs::write(&path, &entries).unwrap();
            let config = rosec_core::config_load::load(&path).unwrap().config;
            let mut owners = Vec::new();
            for entry in &config.provider {
                let binding = crate::login_slot_policy::configured_binding(entry).unwrap();
                let EnrollmentState::Ready(owner) =
                    EnrollmentState::open(&path, entry, binding).unwrap()
                else {
                    panic!("enrollment unavailable");
                };
                let degraded =
                    LogoutReceipt::for_degraded(&path, &entry.id, owner.binding).unwrap();
                assert_eq!(degraded.id, owner.logout.id);
                owners.push(owner);
            }
            reconcile_disk(&path);
            assert!(owners[0].directory.join("work_personal.owner").is_file());
            assert!(
                !owners[0]
                    .directory
                    .parent()
                    .unwrap()
                    .join("work.owner")
                    .exists()
            );
            // Remove a dotted ID directly from TOML, then recover an interrupted detach by
            // discovering a hashed journal without an ID in its filename.
            rosec_core::config_edit::remove_provider(&path, ids[0]).unwrap();
            reconcile_disk(&path);
            assert!(owners[0].revision().is_err());
            let interrupted = &owners[2];
            let auth =
                cache::store_file_path(&interrupted.storage_id, cache::StoreKind::Auth).unwrap();
            fs::create_dir_all(&auth).unwrap();
            assert!(detach(&path, ids[2]).is_err());
            fs::remove_dir(&auth).unwrap();
            reconcile_disk(&path);
            assert!(interrupted.revision().is_err());
            for index in [1, 3] {
                owners[index].revision().unwrap();
                assert_eq!(detach(&path, ids[index]).unwrap().unwrap().id, ids[index]);
                assert!(owners[index].revision().is_err());
            }
            assert!(
                rosec_core::config_load::load(&path)
                    .unwrap()
                    .config
                    .provider
                    .is_empty()
            );
        });
    }

    #[test]
    fn first_attach_cannot_publish_a_receipt_before_its_owner() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, LIVE_ENTRY).unwrap();
            let initial = attach(&config);
            let mut owner = initial.current_owner().unwrap();
            let path = &initial.logout.owner_path;
            fs::remove_file(&initial.logout.path).unwrap();
            fs::remove_file(path).unwrap();
            owner.logout_id = None;

            // Fail the first atomic owner write after the receipt ID is selected.
            fs::create_dir(path).unwrap();
            assert!(LogoutReceipt::attach(&initial.directory, "work", &mut owner).is_err());
            assert!(!initial.logout.path.exists());
            fs::remove_dir(path).unwrap();
            attach(&config).authorization().unwrap();
        });
    }

    #[test]
    fn missing_live_owner_preserves_receipt_until_owner_returns() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            fs::write(&path, LIVE_ENTRY).unwrap();
            let owner = attach(&path);
            let (revision, epoch) = owner.authorization().unwrap();
            owner
                .activate(revision, epoch, [1; 32], [2; 32], || Ok(()))
                .unwrap();
            let saved = owner.logout.owner_path.with_extension("saved");
            fs::rename(&owner.logout.owner_path, &saved).unwrap();
            let config = rosec_core::config_load::load(&path).unwrap().config;
            let entry = &config.provider[0];
            let binding = crate::login_slot_policy::configured_binding(entry).unwrap();
            assert!(matches!(
                EnrollmentState::open(&path, entry, binding),
                Ok(EnrollmentState::OnlineOnly(_))
            ));
            assert!(!owner.logout.owner_path.exists());
            fs::rename(saved, &owner.logout.owner_path).unwrap();
            assert_eq!(attach(&path).require_active([2; 32]).unwrap(), epoch);
        });
    }

    #[test]
    fn live_owner_checks_ignore_remote_cache_journals_but_respect_detach() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            fs::write(&path, LIVE_ENTRY).unwrap();
            let owner = attach(&path);
            let pending = cache::data_directory()
                .unwrap()
                .join("pending-cache-policy");
            fs::write(&pending, b"unavailable").unwrap();
            owner.authorization().unwrap();
            fs::remove_file(pending).unwrap();
            fs::write(
                owner.directory.join(".cache-revocations.json"),
                b"unavailable",
            )
            .unwrap();
            owner.authorization().unwrap();
            write_record(&owner.directory.join("work.detach"), &Removal::Forgotten).unwrap();
            assert!(matches!(owner.current_guard(), Err(ProviderError::Locked)));
        });
    }

    #[test]
    fn first_registration_can_import_once_per_config() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let a = tmp.path().join("a.toml");
            let b = tmp.path().join("b.toml");
            let entry = "[[provider]]\nid='work'\nkind='protonpass'\n";
            for path in [&a, &b] {
                fs::write(path, entry).unwrap();
            }
            assert!(attach(&a).legacy_import_allowed().unwrap());
            assert!(attach(&a).legacy_import_allowed().unwrap());

            detach(&a, "work").unwrap();
            fs::write(&a, entry).unwrap();
            let reattached = attach(&a);
            assert!(!reattached.legacy_import_allowed().unwrap());
            assert!(attach(&b).legacy_import_allowed().unwrap());
        });
    }

    #[test]
    fn committed_registration_survives_failed_wrapper_cleanup() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            fs::write(&path, "[[provider]]\nid='work'\nkind='protonpass'\n").unwrap();
            let owner = attach(&path);
            let key = cache::derive_cache_key(b"machine", "previous", "work").unwrap();
            let slot = login_slot::LoginSlot::wrap(
                &owner.binding,
                b"machine",
                b"login",
                key,
                "slot".into(),
                "PAM".into(),
            )
            .unwrap();
            let (mut revision, epoch) = owner.authorization().unwrap();
            owner
                .publish_snapshot(
                    slot.key_id,
                    SnapshotRevision::Authenticated(&mut revision),
                    || Ok(()),
                )
                .unwrap();
            owner.save_slot(revision, epoch, slot).unwrap();
            let slot_path = cache::store_file_path(&owner.storage_id, cache::StoreKind::Vault)
                .unwrap()
                .with_extension("login-slots");
            let saved = slot_path.with_extension("saved");
            fs::rename(&slot_path, &saved).unwrap();
            fs::create_dir(&slot_path).unwrap();
            let replacement =
                crate::wasm_cred::RegisteredToken::seal(&owner.storage_id, "new-pass", "new-token")
                    .unwrap();
            let mut revision = owner
                .replace_registration(owner.revision().unwrap(), replacement)
                .unwrap();
            assert!(owner.login_slot(&owner.binding).unwrap().is_none());
            owner
                .publish_snapshot(
                    [7; 32],
                    SnapshotRevision::Authenticated(&mut revision),
                    || Ok(()),
                )
                .unwrap();
            fs::remove_dir(&slot_path).unwrap();
            fs::rename(saved, &slot_path).unwrap();

            let restored = attach(&path);
            assert!(!restored.legacy_import_allowed().unwrap());
            assert!(restored.login_slot(&restored.binding).unwrap().is_none());
            assert_eq!(
                restored
                    .registration()
                    .unwrap()
                    .unwrap()
                    .open(&restored.storage_id, "new-pass")
                    .unwrap()
                    .as_str(),
                "new-token"
            );
            assert!(
                login_slot::load(&restored.storage_id, &restored.binding)
                    .unwrap()
                    .is_some()
            );
        });
    }

    #[test]
    fn reconcile_tracks_disabled_and_removed_entries_per_config() {
        cache::tests::with_tmp_home(|| {
            let temp = tempfile::tempdir().unwrap();
            let a = temp.path().join("a.toml");
            let b = temp.path().join("b.toml");
            for path in [&a, &b] {
                fs::write(path, ENTRY).unwrap();
            }
            let first = attach(&a);
            let second = attach(&b);
            assert_ne!(first.cache_id, second.cache_id);
            fs::write(&a, format!("{ENTRY}enabled=false\n")).unwrap();
            reconcile_disk(&a);
            first.current_guard().unwrap();
            fs::remove_file(&a).unwrap();
            reconcile_disk(&a);
            first.current_guard().unwrap();
            fs::write(&a, "").unwrap();
            reconcile_disk(&a);
            assert!(first.current_guard().is_err());
            second.current_guard().unwrap();
            fs::write(&a, ENTRY).unwrap();
            let replacement = attach(&a);
            assert_ne!(replacement.storage_id, first.storage_id);
            assert!(first.current_guard().is_err());
        });
    }
    #[test]
    fn disabling_offline_cache_revokes_enrollment_across_reload_and_restart() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            for kind in ["bitwarden-pm", "protonpass"] {
                let entry = format!(
                    "[[provider]]\nid='{kind}'\nkind='{kind}'\noptions.device_id='fixture'\n"
                );
                fs::write(&config, &entry).unwrap();
                let open = || {
                    let loaded = rosec_core::config_load::load(&config).unwrap().config;
                    let entry = &loaded.provider[0];
                    let binding = crate::login_slot_policy::configured_binding(entry).unwrap();
                    Enrollment::attach(&config, &entry.id, binding, entry)
                };
                let owner = open().unwrap();
                let mut revision = owner.revision().unwrap();
                if kind == "protonpass" {
                    let credential = crate::wasm_cred::RegisteredToken::seal(
                        &owner.storage_id,
                        "primary",
                        "test-token",
                    )
                    .unwrap();
                    revision = owner.replace_registration(revision, credential).unwrap();
                }
                assert_eq!(owner.revision().unwrap(), revision);
                let registration = owner.registration().unwrap().map(|r| r.salt);
                let (mut revision, epoch) = owner.authorization().unwrap();
                let snapshot =
                    cache::store_file_path(&owner.cache_id, cache::StoreKind::Vault).unwrap();
                let key = [1; 32];
                let tag = [2; 32];
                owner
                    .publish_snapshot(key, SnapshotRevision::Authenticated(&mut revision), || {
                        Ok(())
                    })
                    .unwrap();
                owner
                    .activate(revision, epoch, key, tag, || Ok(()))
                    .unwrap();
                fs::create_dir_all(&snapshot).unwrap();

                // A blocked unlink must still revoke the old slot and prevent re-enable.
                fs::write(&config, format!("{entry}offline_cache=false\n")).unwrap();
                let mut disabled_config = rosec_core::config_load::load(&config).unwrap().config;
                assert!(reconcile(&config, &mut disabled_config).is_err());
                let disabled = open().unwrap();
                assert!(disabled.require_cache_enabled().is_err());
                assert!(owner.require_active(tag).is_err());
                assert!(
                    owner
                        .publish_snapshot::<()>(key, SnapshotRevision::Sync(revision), || panic!(
                            "stale sync"
                        ))
                        .is_err()
                );

                fs::write(&config, &entry).unwrap();
                let online_only = open().unwrap();
                assert!(online_only.cache_cleanup_pending);
                assert!(online_only.require_cache_enabled().is_err());
                assert_eq!(
                    online_only.registration().unwrap().map(|r| r.salt),
                    registration
                );
                fs::remove_dir(&snapshot).unwrap();
                fs::write(&snapshot, b"old snapshot").unwrap();
                let reopened = open().unwrap();
                assert!(!snapshot.exists());
                assert!(reopened.require_active(tag).is_err());
                assert_eq!(
                    reopened.registration().unwrap().map(|r| r.salt),
                    registration
                );
                assert!(
                    reopened
                        .activate(revision, epoch, key, tag, || Ok(()))
                        .is_err()
                );

                let (mut fresh_revision, fresh_epoch) = reopened.authorization().unwrap();
                reopened
                    .publish_snapshot(
                        key,
                        SnapshotRevision::Authenticated(&mut fresh_revision),
                        || Ok(()),
                    )
                    .unwrap();
                reopened
                    .activate(fresh_revision, fresh_epoch, key, [3; 32], || Ok(()))
                    .unwrap();
                assert!(reopened.require_active([3; 32]).is_ok());
                assert!(
                    owner
                        .publish_snapshot::<()>(key, SnapshotRevision::Sync(revision), || panic!(
                            "stale refresh replaced fresh snapshot"
                        ))
                        .is_err()
                );
                reopened
                    .publish_snapshot(
                        key,
                        SnapshotRevision::Sync(reopened.revision().unwrap()),
                        || Ok(()),
                    )
                    .unwrap();
            }
        });
    }

    #[test]
    fn cache_revocation_survives_an_interrupted_owner_write() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            let (revision, epoch) = owner.authorization().unwrap();
            owner
                .activate(revision, epoch, [1; 32], [2; 32], || Ok(()))
                .unwrap();

            fs::write(&config, format!("{ENTRY}offline_cache=false\n")).unwrap();
            let disabled = rosec_core::config_load::load(&config).unwrap().config;
            let path = owner.directory.join("work.owner");
            let mut prior = owner.current_owner().unwrap();
            record_cache_revocations(&config, &disabled).unwrap();
            // Force the atomic replacement to fail, then restore the original owner.
            let saved = path.with_extension("saved");
            fs::rename(&path, &saved).unwrap();
            fs::create_dir(&path).unwrap();
            assert!(apply_cache_policy(&path, &mut prior, "work", false).is_err());
            fs::remove_dir(&path).unwrap();
            fs::rename(saved, path).unwrap();
            assert!(owner.require_active([2; 32]).is_err());
            fs::write(&config, ENTRY).unwrap();
            let restarted = attach(&config);
            restarted.require_cache_enabled().unwrap();
            assert!(restarted.require_active([2; 32]).is_err());
        });
    }

    #[test]
    fn detach_retains_revocation_until_snapshot_cleanup_finishes() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            let snapshot =
                cache::store_file_path(&owner.cache_id, cache::StoreKind::Vault).unwrap();
            fs::create_dir_all(&snapshot).unwrap();
            fs::write(&config, format!("{ENTRY}offline_cache=false\n")).unwrap();
            let mut disabled = rosec_core::config_load::load(&config).unwrap().config;
            assert!(reconcile(&config, &mut disabled).is_err());
            assert!(detach(&config, "work").is_err());
            assert!(owner.directory.join("work.owner").is_file());
            assert!(owner.directory.join("work.detach").is_file());

            fs::remove_dir(&snapshot).unwrap();
            fs::write(&snapshot, b"old snapshot").unwrap();
            reconcile_disk(&config);
            assert!(!snapshot.exists());
            fs::write(&config, ENTRY).unwrap();
            let replacement = attach(&config);
            assert_ne!(owner.storage_id, replacement.storage_id);
            assert_eq!(owner.cache_id, replacement.cache_id);
        });
    }

    #[test]
    fn fresh_cache_enrollment_retires_every_credential_covered_by_a_legacy_marker() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            let data_key = cache::derive_cache_key(&[1; 32], "primary", &owner.cache_id).unwrap();
            let (mut revision, _) = owner.authorization().unwrap();
            owner
                .publish_snapshot(
                    login_slot::key_id(&data_key),
                    SnapshotRevision::Authenticated(&mut revision),
                    || Ok(()),
                )
                .unwrap();
            let make_slot = |binding: &[u8; 32], label: &str| {
                login_slot::LoginSlot::wrap(
                    binding,
                    &[1; 32],
                    b"fixture credential",
                    login_slot::copy_key(&data_key),
                    label.into(),
                    label.into(),
                )
                .unwrap()
            };
            let add_login = || {
                let slot = make_slot(&owner.binding, "login");
                let tag = slot.tag;
                let (revision, epoch) = owner.authorization().unwrap();
                owner.save_slot(revision, epoch, slot).unwrap();
                tag
            };
            let add_hardware = || {
                let credential = rosec_core::HardwareCredential {
                    credential_id: vec![7],
                    salt: [3; 32],
                };
                let wrapper = make_slot(
                    &HardwareSlot::binding(&owner.binding, &credential),
                    "security key",
                );
                let tag = wrapper.tag;
                let (revision, epoch) = owner.authorization().unwrap();
                owner
                    .save_hardware(
                        revision,
                        epoch,
                        HardwareSlot {
                            credential,
                            wrapper,
                        },
                    )
                    .map(|()| tag)
            };

            let login = add_login();
            let key = add_hardware().unwrap();
            let marker = cache::store_file_path(&owner.storage_id, cache::StoreKind::Vault)
                .unwrap()
                .with_extension("login-slots.pending");
            fs::create_dir(&marker).unwrap();
            assert!(owner.hardware_slots().unwrap().is_empty());
            assert!(add_hardware().is_err());
            assert!(attach(&config).require_active(key).is_err());
            assert!(owner.require_active(login).is_err());
            fs::remove_dir(&marker).unwrap();
            fs::write(&marker, b"").unwrap();
            let replacement = add_hardware().unwrap();
            assert!(!marker.exists());
            assert!(owner.login_slot(&owner.binding).unwrap().is_none());
            owner.require_active(replacement).unwrap();
            assert!(owner.require_active(key).is_err());

            fs::write(&marker, b"").unwrap();
            let login = add_login();
            assert!(!marker.exists());
            assert!(owner.require_active(replacement).is_err());
            owner.require_active(login).unwrap();

            let key = add_hardware().unwrap();
            fs::write(&marker, b"").unwrap();
            let (revision, epoch) = owner.authorization().unwrap();
            owner.remove_slot(revision, Some(epoch)).unwrap();
            assert!(!marker.exists());
            assert!(owner.require_active(key).is_err());
            assert!(owner.require_active(login).is_err());
        });
    }

    #[test]
    fn active_login_recovery_survives_a_missing_or_mismatched_wrapper() {
        use rosec_core::LoginPasswordRecovery;

        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            let key = cache::derive_cache_key(&[2; 32], "primary", &owner.cache_id).unwrap();
            let wrap = |id: &str| {
                login_slot::LoginSlot::wrap(
                    &owner.binding,
                    &[1; 32],
                    b"linux",
                    login_slot::copy_key(&key),
                    id.into(),
                    "pam".into(),
                )
                .unwrap()
            };
            let (mut revision, epoch) = owner.authorization().unwrap();
            owner
                .publish_snapshot(
                    login_slot::key_id(&key),
                    SnapshotRevision::Authenticated(&mut revision),
                    || Ok(()),
                )
                .unwrap();
            owner.save_slot(revision, epoch, wrap("original")).unwrap();
            let path = cache::store_file_path(&owner.storage_id, cache::StoreKind::Vault)
                .unwrap()
                .with_extension("login-slots");
            let original = fs::read(&path).unwrap();
            let check_recovery = || {
                assert!(owner.login_slot(&owner.binding).unwrap().is_none());
                assert_eq!(
                    owner.recovery_without_wrapper().unwrap(),
                    LoginPasswordRecovery::Enrolled("pam".into())
                );
            };
            fs::remove_file(&path).unwrap();
            check_recovery();
            {
                let _writing = lock(&owner.directory).unwrap();
                assert!(matches!(
                    owner.recovery_without_wrapper(),
                    Err(ProviderError::Unavailable(_))
                ));
            }
            for field in ["/binding/0", "/slots/0/tag/0", "/slots/0/key_id/0"] {
                let mut record: serde_json::Value = serde_json::from_slice(&original).unwrap();
                let byte = record.pointer_mut(field).unwrap();
                *byte = (byte.as_u64().unwrap() ^ 1).into();
                fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
                check_recovery();
            }

            let (fresh, epoch) = owner.authorization().unwrap();
            owner.save_slot(fresh, epoch, wrap("replacement")).unwrap();
            let slot = owner.login_slot(&owner.binding).unwrap().unwrap();
            assert_eq!(slot.id, "replacement");
            owner.require_active(slot.tag).unwrap();
            let (fresh, epoch) = owner.authorization().unwrap();
            owner.remove_slot(fresh, Some(epoch)).unwrap();
            assert_eq!(
                owner.recovery_without_wrapper().unwrap(),
                LoginPasswordRecovery::None
            );
        });
    }

    #[test]
    fn password_recovery_hint_survives_wrapper_cleanup_but_cannot_authorize_unlock() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            assert_eq!(
                owner.recovery_without_wrapper().unwrap(),
                rosec_core::LoginPasswordRecovery::None
            );
            // A legacy suspension marker can outlive the password wrapper.
            let marker = cache::store_file_path(&owner.storage_id, cache::StoreKind::Vault)
                .unwrap()
                .with_extension("login-slots.pending");
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            fs::write(&marker, b"").unwrap();
            assert_eq!(
                owner.recovery_without_wrapper().unwrap(),
                rosec_core::LoginPasswordRecovery::UnknownSuspended
            );
            fs::remove_file(marker).unwrap();
            let (revision, epoch) = owner.authorization().unwrap();
            let key = cache::derive_cache_key(&[2; 32], "primary", &owner.cache_id).unwrap();
            let slot = login_slot::LoginSlot::wrap(
                &owner.binding,
                &[1; 32],
                b"linux",
                key,
                "test".into(),
                "PAM".into(),
            )
            .unwrap();
            let tag = slot.tag;
            owner.save_slot(revision, epoch, slot).unwrap();
            assert!(owner.login_slot(&owner.binding).unwrap().is_some());
            let revoked = owner.revoke().unwrap().unwrap();
            owner.cleanup_revoked(revoked).unwrap();
            let owner = attach(&config);
            assert_eq!(
                owner.recovery_without_wrapper().unwrap(),
                rosec_core::LoginPasswordRecovery::Enrolled("pam".into())
            );
            assert!(matches!(
                owner.require_active(tag),
                Err(ProviderError::LocalUnlockSuspended)
            ));
            let (fresh, new_epoch) = owner.authorization().unwrap();
            owner
                .activate(fresh, new_epoch, [0; 32], tag, || Ok(()))
                .unwrap();
            // This simulated activation publishes only the owner tag.
            assert_eq!(
                owner.recovery_without_wrapper().unwrap(),
                rosec_core::LoginPasswordRecovery::Enrolled("pam".into())
            );
            owner.require_active(tag).unwrap();
            let (fresh, new_epoch) = owner.authorization().unwrap();
            owner.remove_slot(fresh, Some(new_epoch)).unwrap();
            assert_eq!(
                owner.recovery_without_wrapper().unwrap(),
                rosec_core::LoginPasswordRecovery::None
            );
        });
    }

    #[test]
    fn refresh_suspension_requires_snapshot_publication_and_respects_logout() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            let key = [1; 32];
            let tag = [2; 32];
            let (mut revision, epoch) = owner.authorization().unwrap();
            owner
                .publish_snapshot(key, SnapshotRevision::Authenticated(&mut revision), || {
                    Ok(())
                })
                .unwrap();
            owner
                .activate(revision, epoch, key, tag, || Ok(()))
                .unwrap();

            let check = owner.begin_session_check(None).unwrap();
            owner
                .finish_session_check(check, SessionCheckOutcome::RefreshRejected)
                .unwrap();
            let owner = attach(&config);
            let mut revision = owner.revision().unwrap();
            assert!(owner.require_active(tag).is_err());
            owner
                .publish_snapshot(key, SnapshotRevision::Sync(revision), || Ok(()))
                .unwrap();
            assert!(owner.require_snapshot_access().is_err());
            let failed =
                owner.publish_snapshot(key, SnapshotRevision::Authenticated(&mut revision), || {
                    Err::<(), _>(ProviderError::Unavailable("snapshot write failed".into()))
                });
            assert!(failed.is_err());
            assert!(owner.require_snapshot_access().is_err());
            assert!(owner.require_active(tag).is_err());

            owner.revoke().unwrap();
            assert!(matches!(
                owner.publish_snapshot(key, SnapshotRevision::Authenticated(&mut revision), || Ok(
                    ()
                )),
                Err(ProviderError::Locked)
            ));
            let mut revision = owner.revision().unwrap();
            owner
                .publish_snapshot(key, SnapshotRevision::Authenticated(&mut revision), || {
                    Ok(())
                })
                .unwrap();
            assert!(owner.require_active(tag).is_err());
            assert!(owner.require_snapshot_access().is_ok());
        });
    }

    #[test]
    fn only_confirmed_session_checks_preserve_pending_grants() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            let (rev, epoch) = owner.authorization().unwrap();
            let first = owner.begin_session_check(None).unwrap();
            owner
                .finish_session_check(first, SessionCheckOutcome::Confirmed)
                .unwrap();
            let second = owner.begin_session_check(None).unwrap();
            owner
                .finish_session_check(second, SessionCheckOutcome::Confirmed)
                .unwrap();
            owner
                .activate(rev, epoch, [0; 32], [1; 32], || Ok(()))
                .unwrap();

            let data_key = cache::derive_cache_key(&[1; 32], "primary", &owner.cache_id).unwrap();
            let slot = login_slot::LoginSlot::wrap(
                &owner.binding,
                &[1; 32],
                b"linux",
                data_key,
                "test".into(),
                "PAM".into(),
            )
            .unwrap();
            let tag = slot.tag;
            let (rev, epoch) = owner.authorization().unwrap();
            owner.save_slot(rev, epoch, slot).unwrap();
            let path = cache::store_file_path(&owner.storage_id, cache::StoreKind::Vault)
                .unwrap()
                .with_extension("login-slots");
            let backup = fs::read(&path).unwrap();
            let (old, epoch) = owner.authorization().unwrap();
            let clean = owner.begin_session_check(None).unwrap();
            assert!(owner.require_active(tag).is_err());
            owner
                .finish_session_check(clean, SessionCheckOutcome::Confirmed)
                .unwrap();
            owner.require_active(tag).unwrap();
            let (pending, _) = owner.authorization().unwrap();
            let failed = owner.begin_session_check(None).unwrap();
            owner
                .finish_session_check(failed, SessionCheckOutcome::Unconfirmed)
                .unwrap();
            assert!(owner.remove_slot(pending, Some(epoch)).is_err());
            owner.require_active(tag).unwrap();
            let (pending, _) = owner.authorization().unwrap();
            let _interrupted = owner.begin_session_check(None).unwrap();

            fs::remove_file(&path).unwrap();
            fs::write(&path, backup).unwrap();
            let restarted = attach(&config);
            assert_eq!(
                login_slot::load(&restarted.storage_id, &restarted.binding)
                    .unwrap()
                    .unwrap()
                    .tag,
                tag
            );
            assert!(restarted.require_active(tag).is_err());
            for grant in [old, pending] {
                assert!(
                    restarted
                        .activate(grant, epoch, [0; 32], tag, || panic!(
                            "stale grant committed"
                        ))
                        .is_err()
                );
            }
            let later = restarted.begin_session_check(None).unwrap();
            restarted
                .finish_session_check(later, SessionCheckOutcome::Confirmed)
                .unwrap();
            assert!(restarted.require_active(tag).is_err());
            assert!(restarted.remove_slot(pending, Some(epoch)).is_err());
            let (fresh, epoch) = restarted.authorization().unwrap();
            restarted
                .activate(fresh, epoch, [0; 32], tag, || Ok(()))
                .unwrap();
            restarted.require_active(tag).unwrap();
        });
    }

    #[test]
    fn retired_logout_cannot_revoke_a_reattached_owner() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let old = attach(&config);
            detach(&config, "work").unwrap();
            fs::write(&config, ENTRY).unwrap();
            let new = attach(&config);
            let (rev, epoch) = new.authorization().unwrap();
            new.activate(rev, epoch, [0; 32], [7; 32], || Ok(()))
                .unwrap();
            assert_eq!(old.revoke().unwrap(), None);
            new.require_active([7; 32]).unwrap();
        });
    }

    #[test]
    fn degraded_logout_recovers_the_same_owner_and_excludes_a_reattachment() {
        use rosec_core::LogoutEnrollment;

        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let entry = &rosec_core::config_load::load(&config)
                .unwrap()
                .config
                .provider[0];
            let binding = crate::login_slot_policy::configured_binding(entry).unwrap();
            let scope = Enrollment::scope(&config, binding).unwrap();
            assert!(LogoutReceipt::for_degraded(&config, "work", scope).is_err());
            let first = attach(&config);
            detach(&config, "work").unwrap();
            fs::write(&config, ENTRY).unwrap();
            let degraded = LogoutReceipt::for_degraded(&config, "work", scope).unwrap();
            let owner = attach(&config);
            assert_ne!(first.identity(), degraded.identity());
            assert_eq!(degraded.identity(), owner.identity());
            assert!(degraded.current_guard().is_ok());
            let journal = degraded.owner_path.with_extension("detach");
            write_record(&journal, &Removal::Forgotten).unwrap();
            assert!(degraded.current_guard().is_err());
            unlink(&journal).unwrap();
            let (rev, epoch) = owner.authorization().unwrap();
            owner
                .activate(rev, epoch, [0; 32], [8; 32], || Ok(()))
                .unwrap();
            degraded.revoke_local_unlock().unwrap();
            assert!(owner.require_active([8; 32]).is_err());
            fs::remove_file(&degraded.path).unwrap();
            let recovered_receipt = LogoutReceipt::for_degraded(&config, "work", scope).unwrap();
            assert!(owner.authorization().is_err());
            recovered_receipt.revoke_local_unlock().unwrap();
            assert!(degraded.path.is_file());
            let repaired = attach(&config);
            assert_eq!(recovered_receipt.identity(), repaired.identity());
            assert_eq!(repaired.identity(), degraded.identity());
            let (rev, fresh) = repaired.authorization().unwrap();
            repaired
                .activate(rev, fresh, [0; 32], [8; 32], || Ok(()))
                .unwrap();
            recovered_receipt.revoke_local_unlock().unwrap();
            assert!(repaired.require_active([8; 32]).is_err());

            detach(&config, "work").unwrap();
            fs::write(&config, ENTRY).unwrap();
            let replacement = attach(&config);
            let (rev, epoch) = replacement.authorization().unwrap();
            replacement
                .activate(rev, epoch, [0; 32], [9; 32], || Ok(()))
                .unwrap();
            assert!(degraded.current_guard().is_err());
            degraded.revoke_local_unlock().unwrap();
            replacement.require_active([9; 32]).unwrap();
        });
    }

    #[test]
    fn a_reused_provider_id_cannot_revoke_a_different_account() {
        use rosec_core::LogoutEnrollment;

        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("config.toml");
            fs::write(&path, ENTRY).unwrap();
            let original = attach(&path);
            let other_binding = Enrollment::scope(&path, [2; 32]).unwrap();
            assert!(LogoutReceipt::for_degraded(&path, "work", other_binding).is_err());
            detach(&path, "work").unwrap();
            fs::write(&path, ENTRY).unwrap();
            let late = LogoutReceipt::for_degraded(&path, "work", original.binding).unwrap();
            assert!(LogoutReceipt::for_degraded(&path, "work", other_binding).is_err());

            let entry = &rosec_core::config_load::load(&path)
                .unwrap()
                .config
                .provider[0];
            let replacement = Enrollment::attach(&path, "work", [2; 32], entry).unwrap();
            let (rev, epoch) = replacement.authorization().unwrap();
            replacement
                .activate(rev, epoch, [3; 32], [4; 32], || Ok(()))
                .unwrap();
            late.revoke_local_unlock().unwrap();
            assert_eq!(replacement.require_active([4; 32]).unwrap(), epoch);
        });
    }

    #[test]
    fn cache_epoch_restore_cannot_reverse_degraded_logout() {
        use rosec_core::LogoutEnrollment;
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            let (rev, epoch) = owner.authorization().unwrap();
            owner
                .activate(rev, epoch, [0; 32], [7; 32], || Ok(()))
                .unwrap();
            let (pending, _) = owner.authorization().unwrap();
            let degraded = LogoutReceipt::for_degraded(&config, "work", owner.binding).unwrap();
            degraded.revoke_local_unlock().unwrap();
            let cached_epoch = cache::store_file_path(&owner.cache_id, cache::StoreKind::Auth)
                .unwrap()
                .with_extension("epoch");
            write_record(&cached_epoch, &epoch).unwrap();

            let restarted = attach(&config);
            assert!(restarted.require_active([7; 32]).is_err());
            assert!(
                restarted
                    .activate(pending, epoch, [0; 32], [8; 32], || Ok(()))
                    .is_err()
            );
            let (rev, fresh) = restarted.authorization().unwrap();
            restarted
                .activate(rev, fresh, [0; 32], [8; 32], || Ok(()))
                .unwrap();
            restarted.require_active([8; 32]).unwrap();
        });
    }

    #[test]
    fn legacy_logout_record_requires_fresh_enrollment() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            let (rev, old) = owner.authorization().unwrap();
            owner
                .activate(rev, old, [0; 32], [4; 32], || Ok(()))
                .unwrap();
            let (pending, _) = owner.authorization().unwrap();
            let record = owner.current_owner().unwrap();
            let legacy = format!(r#"{{"id":{},"owner":{}}}"#, owner.logout.id, record.nonce);
            fs::write(&owner.logout.path, legacy).unwrap();
            assert!(owner.require_active([4; 32]).is_err());
            let upgraded = attach(&config);
            assert!(upgraded.require_active([4; 32]).is_err());
            assert!(
                upgraded
                    .activate(pending, old, [0; 32], [5; 32], || Ok(()))
                    .is_err()
            );
            let (rev, fresh) = upgraded.authorization().unwrap();
            upgraded
                .activate(rev, fresh, [0; 32], [5; 32], || Ok(()))
                .unwrap();
            attach(&config).require_active([5; 32]).unwrap();
        });
    }

    #[test]
    fn changed_snapshot_key_is_fenced_before_a_failed_publication() {
        cache::tests::with_tmp_home(|| {
            let tmp = tempfile::tempdir().unwrap();
            let config = tmp.path().join("config.toml");
            fs::write(&config, ENTRY).unwrap();
            let owner = attach(&config);
            let (mut rev, epoch) = owner.authorization().unwrap();
            owner
                .publish_snapshot(
                    [1; 32],
                    SnapshotRevision::Authenticated(&mut rev),
                    || Ok(()),
                )
                .unwrap();
            owner
                .activate(rev, epoch, [1; 32], [3; 32], || Ok(()))
                .unwrap();
            let (mut rev, _) = owner.authorization().unwrap();
            let old = rev;
            let result =
                owner.publish_snapshot([2; 32], SnapshotRevision::Authenticated(&mut rev), || {
                    assert!(owner.require_active([3; 32]).is_err());
                    Err::<(), _>(ProviderError::Unavailable("interrupted write".into()))
                });
            assert!(result.is_err());
            let restarted = attach(&config);
            assert!(restarted.require_active([3; 32]).is_err());
            assert!(
                restarted
                    .activate(old, epoch, [1; 32], [3; 32], || Ok(()))
                    .is_err()
            );
            assert!(
                restarted
                    .publish_snapshot::<()>([1; 32], SnapshotRevision::Sync(rev), || panic!(
                        "stale refresh"
                    ))
                    .is_err()
            );
        });
    }

    #[test]
    fn revoke_survives_restart_before_slot_cleanup_and_rejects_old_grants() {
        cache::tests::with_tmp_home(|| {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("config.toml");
            fs::write(&path, ENTRY).unwrap();
            let account = attach(&path);
            let (rev, epoch) = account.authorization().unwrap();
            account
                .activate(rev, epoch, [0; 32], [1; 32], || Ok(()))
                .unwrap();
            let (old, epoch) = account.authorization().unwrap();
            account.revoke().unwrap();
            let restarted = attach(&path);
            assert!(restarted.require_active([1; 32]).is_err());
            assert!(
                restarted
                    .activate(old, epoch, [0; 32], [1; 32], || Ok(()))
                    .is_err()
            );

            let (rev, epoch) = restarted.authorization().unwrap();
            restarted
                .activate(rev, epoch, [0; 32], [1; 32], || Ok(()))
                .unwrap();
            let (rev, old_epoch) = restarted.authorization().unwrap();
            rosec_core::LogoutEnrollment::revoke_local_unlock(&restarted.logout).unwrap();
            assert!(restarted.require_active([1; 32]).is_err());
            assert!(
                restarted
                    .activate(rev, old_epoch, [0; 32], [1; 32], || Ok(()))
                    .is_err()
            );
            assert!(restarted.remove_slot(rev, Some(old_epoch)).is_err());
            assert_eq!(restarted.revision().unwrap(), rev);
            let (rev, fresh) = restarted.authorization().unwrap();
            restarted
                .activate(rev, fresh, [0; 32], [1; 32], || Ok(()))
                .unwrap();
            restarted.require_active([1; 32]).unwrap();
            let (rev, fresh) = restarted.authorization().unwrap();
            assert!(
                restarted
                    .activate(rev, fresh, [0; 32], [2; 32], || Err(ProviderError::Locked))
                    .is_err()
            );
            assert!(account.require_active([1; 32]).is_err());
            assert!(account.require_active([2; 32]).is_err());
            assert_eq!(
                account.recovery_without_wrapper().unwrap(),
                rosec_core::LoginPasswordRecovery::Enrolled("pam".into())
            );
        });
    }
    #[test]
    fn detach_recovery_uses_the_cache_default_of_the_journal_writer() {
        cache::tests::with_tmp_home(|| {
            let temp = tempfile::tempdir().unwrap();
            let source =
                "[[provider]]\nid='work'\nkind='bitwarden-sm'\noptions={organization_id='org'}\n";
            for (version, policy_at_detach, should_remove) in [
                ("Explicit", true, true),
                ("Explicit", false, false),
                ("ExplicitV2", false, true),
                ("ExplicitV2", true, false),
            ] {
                let path = temp
                    .path()
                    .join(format!("{version}-{policy_at_detach}.toml"));
                fs::write(&path, source).unwrap();
                let config: Config =
                    toml::from_str(&format!("{source}offline_cache={policy_at_detach}")).unwrap();
                // Historical journal writers hashed the entire serialized entry with a boolean.
                let mut value = serde_json::to_value(&config.provider[0]).unwrap();
                value.sort_all_objects();
                let digest: [u8; 32] = Sha256::digest(serde_json::to_vec(&value).unwrap()).into();
                let dir = directory(&path).unwrap();
                fs::create_dir_all(&dir).unwrap();
                let journal = dir.join("work.detach");
                write_record(&journal, &serde_json::json!({(version): digest})).unwrap();

                reconcile_disk(&path);
                let current = rosec_core::config_load::load(&path).unwrap().config;
                assert_eq!(current.provider.is_empty(), should_remove);
                assert!(!journal.exists());
            }
        });
    }

    #[test]
    fn recovered_detach_keeps_the_sm_owner_until_the_entry_is_removable() {
        cache::tests::with_tmp_home(|| {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("config.toml");
            let source = "[[provider]]\nid='work'\nkind='bitwarden-sm'\n[provider.options]\norganization_id='test-org'\n";
            fs::write(&path, source).unwrap();
            let owner = attach(&path);
            let config = rosec_core::config_load::load(&path).unwrap().config;
            let journal = owner.directory.join("work.detach");
            write_record(
                &journal,
                &Removal::ExplicitV2(target(&config.provider[0]).unwrap()),
            )
            .unwrap();

            fs::write(temp.path().join("providers.toml"), source).unwrap();
            fs::write(&path, "include=['providers.toml']\n").unwrap();
            assert!(detach(&path, "work").is_err());
            assert!(owner.directory.join("work.owner").is_file());
            assert!(journal.is_file());

            fs::write(&path, source).unwrap();
            assert!(detach(&path, "work").unwrap().is_some());
            assert!(!journal.exists());
        });
    }

    #[test]
    fn failed_detach_recovers_and_preserves_replacement_config() {
        cache::tests::with_tmp_home(|| {
            let temp = tempfile::tempdir().unwrap();
            for replace in [false, true] {
                let path = temp.path().join(format!("{replace}.toml"));
                fs::write(&path, ENTRY).unwrap();
                let old = attach(&path);
                let auth = cache::store_file_path(&old.storage_id, cache::StoreKind::Auth).unwrap();
                fs::create_dir_all(&auth).unwrap();
                assert!(detach(&path, "work").is_err());
                assert_eq!(fs::read_to_string(&path).unwrap(), ENTRY);
                assert!(old.current_guard().is_err());
                fs::remove_dir(&auth).unwrap();
                if replace {
                    fs::write(&path, format!("{ENTRY}options.email='new@example.test'\n")).unwrap();
                }
                reconcile_disk(&path);
                let config = rosec_core::config_load::load(&path).unwrap().config;
                assert_eq!(config.provider.len(), usize::from(replace));
                if !replace {
                    detach(&path, "work").unwrap();
                }
                assert!(old.current_guard().is_err());
            }
        });
    }
}
