use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::*;

const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"rosec-provider-login-slot-v1";
const MAX_FILE_BYTES: u64 = 8192;
pub(crate) const MAX_LABEL_BYTES: usize = 256;
const WRAPPED_BYTES: usize = 80;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotFile {
    version: u8,
    binding: [u8; 32],
    slots: Vec<LoginSlot>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginSlot {
    method: Method,
    pub(crate) id: String,
    pub(crate) label: String,
    salt: [u8; 32],
    iv: [u8; 16],
    wrapped: Vec<u8>,
    pub(crate) tag: [u8; 32],
    pub(crate) key_id: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Method {
    LoginPassword,
    GuestCredentialV1,
}

impl Method {
    fn payload_len(self) -> usize {
        match self {
            Self::LoginPassword => 64,
            Self::GuestCredentialV1 => 32,
        }
    }
}

fn path(provider_id: &str) -> Result<PathBuf, ProviderError> {
    Ok(store_file_path(provider_id, StoreKind::Vault)?.with_extension("login-slots"))
}

fn session_check_path(provider_id: &str) -> Result<PathBuf, ProviderError> {
    Ok(path(provider_id)?.with_extension("login-slots.pending"))
}

fn cached_revocation_path(provider_id: &str) -> Result<PathBuf, ProviderError> {
    Ok(path(provider_id)?.with_extension("login-slots.revoked"))
}

fn revocation_path(provider_id: &str) -> Result<PathBuf, ProviderError> {
    Ok(store_file_path(provider_id, StoreKind::Auth)?.with_extension("login-slots.revoked"))
}

fn sync_directory(path: &Path) -> Result<(), ProviderError> {
    let parent = path.parent().ok_or_else(invalid)?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(storage_error)
}

fn clear_marker(path: &Path) -> Result<(), ProviderError> {
    if remove_file(path)? {
        sync_directory(path)?;
    }
    Ok(())
}

pub(crate) fn has_suspension_marker(provider_id: &str) -> Result<bool, ProviderError> {
    Ok(marker_present(&session_check_path(provider_id)?)?
        || marker_present(&cached_revocation_path(provider_id)?)?
        || marker_present(&revocation_path(provider_id)?)?)
}

pub(crate) fn require_confirmed_slot(provider_id: &str) -> Result<(), ProviderError> {
    if has_suspension_marker(provider_id)? {
        return Err(ProviderError::Unavailable(
            crate::enrollment::LOCAL_UNLOCK_SUSPENDED.into(),
        ));
    }
    Ok(())
}

fn marker_present(path: &Path) -> Result<bool, ProviderError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(storage_error(e)),
    }
}

fn invalid() -> ProviderError {
    ProviderError::Unavailable("Invalid local unlock slot".into())
}

fn storage_error(error: impl std::fmt::Display) -> ProviderError {
    ProviderError::Unavailable(format!("Local unlock slot storage: {error}"))
}

pub(crate) fn load(
    provider_id: &str,
    binding: &[u8; 32],
) -> Result<Option<LoginSlot>, ProviderError> {
    Ok(read_record(provider_id)?
        .filter(|record| record.binding == *binding)
        .and_then(|mut record| record.slots.pop()))
}

pub(crate) fn binding_changed(
    provider_id: &str,
    binding: &[u8; 32],
) -> Result<bool, ProviderError> {
    Ok(read_record(provider_id)?.is_some_and(|record| record.binding != *binding))
}

fn read_record(provider_id: &str) -> Result<Option<SlotFile>, ProviderError> {
    let data = match crate::bounded_file::read(&path(provider_id)?, MAX_FILE_BYTES) {
        Ok(data) => data,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(storage_error(e)),
    };
    let record: SlotFile = serde_json::from_slice(&data).map_err(storage_error)?;
    if record.version != VERSION || record.slots.len() > 1 {
        return Err(invalid());
    }
    Ok(Some(record))
}

pub(crate) fn save(
    provider_id: &str,
    binding: [u8; 32],
    slot: LoginSlot,
) -> Result<(), ProviderError> {
    // The caller serializes slot writes. Preserve records a newer daemon may have written.
    read_record(provider_id)?;
    let path = path(provider_id)?;
    let parent = path.parent().ok_or_else(invalid)?;
    std::fs::create_dir_all(parent).map_err(storage_error)?;
    let record = SlotFile {
        version: VERSION,
        binding,
        slots: vec![slot],
    };
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(storage_error)?;
    serde_json::to_writer(&mut temp, &record).map_err(storage_error)?;
    temp.flush().map_err(storage_error)?;
    temp.as_file().sync_all().map_err(storage_error)?;
    temp.persist(&path).map_err(storage_error)?;
    sync_directory(&path)?;
    clear_slot_markers(provider_id)
}

pub(crate) fn delete(provider_id: &str) -> Result<(), ProviderError> {
    let path = path(provider_id)?;
    if remove_file(&path)? {
        sync_directory(&path)?;
    }
    clear_slot_markers(provider_id)
}

fn clear_slot_markers(provider_id: &str) -> Result<(), ProviderError> {
    clear_marker(&session_check_path(provider_id)?)?;
    clear_marker(&revocation_path(provider_id)?)?;
    clear_marker(&cached_revocation_path(provider_id)?)
}

fn remove_file(path: &Path) -> Result<bool, ProviderError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(storage_error(e)),
    }
}

impl LoginSlot {
    fn key(&self, machine: &[u8], password: &[u8]) -> Result<CacheKey, ProviderError> {
        let mut hash = Sha256::new();
        hash.update(DOMAIN);
        hash.update(self.salt);
        derive_key(machine, password, &hash.finalize())
    }

    fn mac(&self, key: &CacheKey, binding: &[u8; 32]) -> Result<HmacSha256, ProviderError> {
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(key.mac_key()).map_err(storage_error)?;
        let metadata = serde_json::to_vec(&(VERSION, binding, &self.method, &self.id, &self.label))
            .map_err(storage_error)?;
        mac.update(DOMAIN);
        mac.update(&metadata);
        mac.update(&self.salt);
        mac.update(&self.iv);
        mac.update(&self.wrapped);
        mac.update(&self.key_id);
        Ok(mac)
    }

    pub(crate) fn wrap(
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
        data_key: CacheKey,
        id: String,
        label: String,
    ) -> Result<Self, ProviderError> {
        Self::new(Method::LoginPassword, key_id(&data_key), id, label).seal(
            binding,
            machine,
            password,
            data_key.data.as_ref(),
        )
    }

    pub(crate) fn wrap_credential(
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
        credential: &[u8; 32],
        id: String,
        label: String,
    ) -> Result<Self, ProviderError> {
        // A password-derived credential must never determine public metadata.
        Self::new(Method::GuestCredentialV1, rand::random(), id, label)
            .seal(binding, machine, password, credential)
    }

    fn new(method: Method, key_id: [u8; 32], id: String, label: String) -> Self {
        Self {
            method,
            id,
            label,
            salt: [0; 32],
            iv: [0; 16],
            wrapped: Vec::new(),
            tag: [0; 32],
            key_id,
        }
    }

    fn seal(
        mut self,
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
        payload: &[u8],
    ) -> Result<Self, ProviderError> {
        if password.is_empty() || self.label.len() > MAX_LABEL_BYTES {
            return Err(ProviderError::InvalidInput(
                "Empty password or oversized label".into(),
            ));
        }
        self.salt = rand::random();
        self.iv = rand::random();
        let key = self.key(machine, password)?;
        let mut buffer = Zeroizing::new([0u8; WRAPPED_BYTES]);
        buffer[..payload.len()].copy_from_slice(payload);
        let encrypted = Aes256CbcEnc::new_from_slices(key.enc_key(), &self.iv)
            .map_err(storage_error)?
            .encrypt_padded::<Pkcs7>(buffer.as_mut(), payload.len())
            .map_err(|_| invalid())?;
        self.wrapped = encrypted.to_vec();
        self.tag = self.mac(&key, binding)?.finalize().into_bytes().into();
        Ok(self)
    }

    pub(crate) fn unwrap(
        &self,
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
    ) -> Result<CacheKey, ProviderError> {
        self.open(Method::LoginPassword, binding, machine, password)
            .map(|data| CacheKey { data })
    }

    pub(crate) fn unwrap_credential(
        &self,
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, ProviderError> {
        self.open(Method::GuestCredentialV1, binding, machine, password)
    }

    pub(crate) fn rewrap(
        self,
        binding: &[u8; 32],
        machine: &[u8],
        old: &[u8],
        new: &[u8],
    ) -> Result<Self, ProviderError> {
        match self.method {
            Method::LoginPassword => {
                let key = self.unwrap(binding, machine, old)?;
                self.seal(binding, machine, new, key.data.as_ref())
            }
            Method::GuestCredentialV1 => {
                let credential = self.unwrap_credential(binding, machine, old)?;
                self.seal(binding, machine, new, credential.as_ref())
            }
        }
    }

    fn open<const N: usize>(
        &self,
        method: Method,
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
    ) -> Result<Zeroizing<[u8; N]>, ProviderError> {
        if self.method != method
            || N != method.payload_len()
            || self.wrapped.len() != N + 16
            || self.label.len() > MAX_LABEL_BYTES
        {
            return Err(invalid());
        }
        let key = self.key(machine, password)?;
        self.mac(&key, binding)?
            .verify_slice(&self.tag)
            .map_err(|_| ProviderError::AuthFailed)?;
        let mut buffer = Zeroizing::new([0u8; WRAPPED_BYTES]);
        let ciphertext = &mut buffer[..self.wrapped.len()];
        ciphertext.copy_from_slice(&self.wrapped);
        let plaintext = Aes256CbcDec::new_from_slices(key.enc_key(), &self.iv)
            .map_err(storage_error)?
            .decrypt_padded::<Pkcs7>(ciphertext)
            .map_err(|_| invalid())?;
        let mut data = Zeroizing::new([0u8; N]);
        if plaintext.len() != data.len() {
            return Err(invalid());
        }
        data.copy_from_slice(plaintext);
        Ok(data)
    }
}

pub(crate) fn key_id(key: &CacheKey) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"rosec-provider-login-slot-cache-key-v1");
    hash.update(key.data.as_ref());
    hash.finalize().into()
}

pub(crate) fn copy_key(key: &CacheKey) -> CacheKey {
    let mut data = Zeroizing::new([0; 64]);
    data.copy_from_slice(key.data.as_ref());
    CacheKey { data }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_credential_slot_uses_random_public_identity_and_rotates() {
        let binding = [1; 32];
        let machine = [2; 32];
        let credential = [3; 32];
        let wrap = || {
            LoginSlot::wrap_credential(
                &binding,
                &machine,
                b"old",
                &credential,
                "slot".into(),
                "pam".into(),
            )
            .unwrap()
        };
        let slot = wrap();
        assert_ne!(slot.key_id, wrap().key_id);
        assert!(slot.unwrap(&binding, &machine, b"old").is_err());
        assert!(slot.unwrap_credential(&[4; 32], &machine, b"old").is_err());
        let key_id = slot.key_id;
        let slot = slot.rewrap(&binding, &machine, b"old", b"new").unwrap();
        assert_eq!(slot.key_id, key_id);
        assert!(slot.unwrap_credential(&binding, &machine, b"old").is_err());
        assert_eq!(
            *slot.unwrap_credential(&binding, &machine, b"new").unwrap(),
            credential
        );
    }

    #[test]
    fn login_slot_save_preserves_unknown_records() {
        crate::cache::tests::with_tmp_home(|| {
            let provider = "slot-format";
            let path = path(provider).unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();

            let binding = [0; 32];
            let sample_slot = || LoginSlot {
                method: Method::LoginPassword,
                id: "fixture".into(),
                label: "fixture".into(),
                salt: [0; 32],
                iv: [0; 16],
                wrapped: vec![0; WRAPPED_BYTES],
                tag: [0; 32],
                key_id: [0; 32],
            };
            let mut unknown_method = serde_json::to_value(SlotFile {
                version: VERSION,
                binding,
                slots: vec![sample_slot()],
            })
            .unwrap();
            let mut future_version = unknown_method.clone();
            future_version["version"] = serde_json::json!(VERSION + 1);
            unknown_method["slots"][0]["method"] = serde_json::json!("security_key");

            for record in [future_version, unknown_method] {
                let bytes = serde_json::to_vec(&record).unwrap();
                std::fs::write(&path, &bytes).unwrap();
                assert!(save(provider, binding, sample_slot()).is_err());
                assert_eq!(std::fs::read(&path).unwrap(), bytes);
            }
        });
    }
}
