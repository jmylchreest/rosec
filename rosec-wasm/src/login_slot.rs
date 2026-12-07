use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::*;

const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"rosec-provider-login-slot-v1";
const MAX_FILE_BYTES: u64 = 8192;
pub(crate) const MAX_LABEL_BYTES: usize = 256;
#[cfg(test)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Method {
    LoginPassword,
    /// Wraps a 32-byte precomputed KDBX password component
    /// (`SHA-256(UTF-8(database_password))`) instead of a cache key.  Used by
    /// password-protected `keepassxc-file` providers so a Linux login password
    /// can unlock the database without Rosec storing the password text.
    PasswordComponent,
}

impl Method {
    /// Plaintext payload length in bytes for this slot method.
    fn payload_len(&self) -> usize {
        match self {
            Method::LoginPassword => 64,
            Method::PasswordComponent => 32,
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
        Self::wrap_payload(
            binding,
            machine,
            password,
            Method::LoginPassword,
            data_key.data.as_ref(),
            key_id(&data_key),
            id,
            label,
        )
    }

    /// Wrap a 32-byte precomputed KDBX password component.
    pub(crate) fn wrap_component(
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
        component: &[u8; 32],
        id: String,
        label: String,
    ) -> Result<Self, ProviderError> {
        Self::wrap_payload(
            binding,
            machine,
            password,
            Method::PasswordComponent,
            component,
            component_key_id(component),
            id,
            label,
        )
    }

    fn wrap_payload(
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
        method: Method,
        payload: &[u8],
        key_id: [u8; 32],
        id: String,
        label: String,
    ) -> Result<Self, ProviderError> {
        if password.is_empty() || label.len() > MAX_LABEL_BYTES {
            return Err(ProviderError::InvalidInput(
                "Empty password or oversized label".into(),
            ));
        }
        if payload.len() != method.payload_len() {
            return Err(invalid());
        }
        let mut slot = Self {
            method,
            id,
            label,
            salt: rand::random(),
            iv: rand::random(),
            wrapped: Vec::new(),
            tag: [0; 32],
            key_id,
        };
        let key = slot.key(machine, password)?;
        // PKCS#7 always appends 1..=16 bytes, so the buffer needs one block
        // of headroom beyond the payload.
        let mut buffer = Zeroizing::new(vec![0u8; payload.len() + 16]);
        buffer[..payload.len()].copy_from_slice(payload);
        let encrypted = Aes256CbcEnc::new_from_slices(key.enc_key(), &slot.iv)
            .map_err(storage_error)?
            .encrypt_padded::<Pkcs7>(buffer.as_mut(), payload.len())
            .map_err(|_| invalid())?;
        slot.wrapped = encrypted.to_vec();
        slot.tag = slot.mac(&key, binding)?.finalize().into_bytes().into();
        Ok(slot)
    }

    pub(crate) fn unwrap(
        &self,
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
    ) -> Result<CacheKey, ProviderError> {
        let payload = self.unwrap_payload(binding, machine, password)?;
        let mut data = Zeroizing::new([0u8; 64]);
        if payload.len() != data.len() {
            return Err(invalid());
        }
        data.copy_from_slice(&payload);
        Ok(CacheKey { data })
    }

    /// Unwrap a slot holding a 32-byte precomputed KDBX password component.
    pub(crate) fn unwrap_component(
        &self,
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, ProviderError> {
        let payload = self.unwrap_payload(binding, machine, password)?;
        let bytes: [u8; 32] = payload
            .as_slice()
            .try_into()
            .map_err(|_| invalid())?;
        Ok(Zeroizing::new(bytes))
    }

    /// Re-wrap this slot's payload under a new login password, preserving the
    /// method, ID, and label.  Used by PAM password rotation.
    pub(crate) fn rewrap(
        &self,
        binding: &[u8; 32],
        machine: &[u8],
        old_password: &[u8],
        new_password: &[u8],
    ) -> Result<Self, ProviderError> {
        let payload = self.unwrap_payload(binding, machine, old_password)?;
        Self::wrap_payload(
            binding,
            machine,
            new_password,
            self.method,
            &payload,
            self.key_id,
            self.id.clone(),
            self.label.clone(),
        )
    }

    fn unwrap_payload(
        &self,
        binding: &[u8; 32],
        machine: &[u8],
        password: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let payload_len = self.method.payload_len();
        let expected_wrapped = payload_len + (16 - payload_len % 16);
        if self.wrapped.len() != expected_wrapped || self.label.len() > MAX_LABEL_BYTES {
            return Err(invalid());
        }
        let key = self.key(machine, password)?;
        self.mac(&key, binding)?
            .verify_slice(&self.tag)
            .map_err(|_| ProviderError::AuthFailed)?;
        let mut buffer = Zeroizing::new(vec![0u8; self.wrapped.len()]);
        buffer.copy_from_slice(&self.wrapped);
        let plaintext = Aes256CbcDec::new_from_slices(key.enc_key(), &self.iv)
            .map_err(storage_error)?
            .decrypt_padded::<Pkcs7>(buffer.as_mut())
            .map_err(|_| invalid())?;
        if plaintext.len() != payload_len {
            return Err(invalid());
        }
        Ok(Zeroizing::new(plaintext.to_vec()))
    }
}

pub(crate) fn key_id(key: &CacheKey) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"rosec-provider-login-slot-cache-key-v1");
    hash.update(key.data.as_ref());
    hash.finalize().into()
}

/// Domain-separated identifier for a wrapped KDBX password component.
pub(crate) fn component_key_id(component: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"rosec-provider-login-slot-password-component-v1");
    hash.update(component);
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

    fn machine() -> Vec<u8> {
        b"test-machine-secret".to_vec()
    }

    #[test]
    fn password_component_slot_roundtrip() {
        let binding = [7u8; 32];
        let component = [42u8; 32];
        let slot = LoginSlot::wrap_component(
            &binding,
            &machine(),
            b"linux-login",
            &component,
            "id-1".into(),
            "label".into(),
        )
        .unwrap();
        assert_eq!(slot.method, Method::PasswordComponent);
        let unwrapped = slot
            .unwrap_component(&binding, &machine(), b"linux-login")
            .unwrap();
        assert_eq!(&*unwrapped, &component);
    }

    #[test]
    fn password_component_slot_rejects_wrong_password_and_binding() {
        let binding = [7u8; 32];
        let component = [42u8; 32];
        let slot = LoginSlot::wrap_component(
            &binding,
            &machine(),
            b"linux-login",
            &component,
            "id-1".into(),
            "label".into(),
        )
        .unwrap();
        let err = slot
            .unwrap_component(&binding, &machine(), b"wrong")
            .unwrap_err();
        assert!(matches!(err, ProviderError::AuthFailed));
        let err = slot
            .unwrap_component(&[8u8; 32], &machine(), b"linux-login")
            .unwrap_err();
        assert!(matches!(err, ProviderError::AuthFailed));
    }

    #[test]
    fn password_component_slot_is_not_a_cache_key() {
        let binding = [7u8; 32];
        let component = [42u8; 32];
        let slot = LoginSlot::wrap_component(
            &binding,
            &machine(),
            b"linux-login",
            &component,
            "id-1".into(),
            "label".into(),
        )
        .unwrap();
        // The cache-key unwrap path must reject a 32-byte component payload.
        assert!(slot.unwrap(&binding, &machine(), b"linux-login").is_err());
        // And a cache-key slot must not unwrap as a component.
        let data_key = CacheKey {
            data: Zeroizing::new([9u8; 64]),
        };
        let cache_slot = LoginSlot::wrap(
            &binding,
            &machine(),
            b"linux-login",
            data_key,
            "id-2".into(),
            "label".into(),
        )
        .unwrap();
        assert!(
            cache_slot
                .unwrap_component(&binding, &machine(), b"linux-login")
                .is_err()
        );
    }

    #[test]
    fn password_component_slot_rewrap_rotates_password() {
        let binding = [7u8; 32];
        let component = [42u8; 32];
        let slot = LoginSlot::wrap_component(
            &binding,
            &machine(),
            b"old-login",
            &component,
            "id-1".into(),
            "label".into(),
        )
        .unwrap();
        let rotated = slot
            .rewrap(&binding, &machine(), b"old-login", b"new-login")
            .unwrap();
        assert_eq!(rotated.method, Method::PasswordComponent);
        assert_eq!(rotated.id, "id-1");
        assert_eq!(rotated.label, "label");
        // Old password no longer opens the rotated slot.
        assert!(
            rotated
                .unwrap_component(&binding, &machine(), b"old-login")
                .is_err()
        );
        let unwrapped = rotated
            .unwrap_component(&binding, &machine(), b"new-login")
            .unwrap();
        assert_eq!(&*unwrapped, &component);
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
