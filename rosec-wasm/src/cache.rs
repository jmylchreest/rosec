//! Encrypted offline cache for WASM providers.
//!
//! The guest exports an opaque blob; this module wraps it in an additional
//! encryption layer bound to the user's password, the machine, and the
//! provider.  On offline unlock the host unwraps and feeds the blob back.
//!
//! # Key derivation
//!
//! ```text
//! cache_key = Argon2id(64 MiB, 3 passes, 1 lane,
//!     password = password, secret = machine_key,
//!     salt = SHA256(b"rosec-provider-cache-v2" || provider_id),
//!     len  = 64          // 32 enc + 32 mac
//! )
//! ```
//!
//! # File format (binary)
//!
//! ```text
//! version: u8 = 2
//! timestamp: i64 (last online confirmation, unix epoch seconds, BE)
//! iv: [u8; 16]
//! ciphertext_len: u32 (BE)
//! ciphertext: [u8; ciphertext_len]
//! mac: [u8; 32]    // HMAC-SHA256(mac_key, version || timestamp || iv || ciphertext)
//! ```
//!
//! # Security
//!
//! - Encrypt-then-MAC: HMAC covers version, timestamp, IV, and ciphertext.
//! - Fresh random IV on every write.
//! - Machine-bound: different `machine_key` → different `cache_key` → HMAC failure.
//! - Password-bound: wrong password → wrong Argon2 output → HMAC failure.
//! - Cache key is zeroized on drop via [`Zeroizing`].

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes256;
use block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use cbc::{Decryptor, Encryptor};
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use rosec_core::ProviderError;
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

#[path = "login_slot.rs"]
pub(crate) mod login_slot;

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcDec = Decryptor<Aes256>;
type Aes256CbcEnc = Encryptor<Aes256>;

/// Decrypted cache contents: `(plaintext_blob, cache_timestamp)`.
pub type CacheContents = (Zeroizing<Vec<u8>>, SystemTime);

/// Current cache file format version.
const CACHE_VERSION: u8 = 2;
const MAX_CACHE_BYTES: usize = 50 * 1024 * 1024;

/// Domain-separates cache keys from WASM credential keys.
const KDF_DOMAIN: &[u8] = b"rosec-provider-cache-v2";

/// Separate paths, key purposes and bounds for vault data and authentication state.
#[derive(Clone, Copy)]
pub(crate) enum StoreKind {
    Vault,
    Auth,
}

impl StoreKind {
    fn domain(self) -> &'static [u8] {
        match self {
            Self::Vault => KDF_DOMAIN,
            Self::Auth => b"rosec-provider-auth-v1",
        }
    }
    fn directory(self) -> &'static str {
        match self {
            Self::Vault => "cache",
            Self::Auth => "auth-cache",
        }
    }
    fn max_bytes(self) -> usize {
        match self {
            Self::Vault => MAX_CACHE_BYTES,
            Self::Auth => 24 * 1024,
        }
    }
}

/// Default maximum cache age (10 days).
pub const DEFAULT_MAX_CACHE_AGE: Duration =
    rosec_core::config::ProviderCacheConfig::DEFAULT.max_age();

/// A 64-byte cache key: 32 bytes encryption + 32 bytes MAC.
///
/// Derived from password and machine secret via Argon2id, scoped to a single
/// provider ID.  Held in memory while the provider is unlocked, zeroized
/// on lock.
pub struct CacheKey {
    data: Zeroizing<[u8; 64]>,
}

impl CacheKey {
    fn enc_key(&self) -> &[u8; 32] {
        self.data[..32]
            .try_into()
            .expect("enc_key slice is 32 bytes")
    }

    fn mac_key(&self) -> &[u8; 32] {
        self.data[32..]
            .try_into()
            .expect("mac_key slice is 32 bytes")
    }
}

impl std::fmt::Debug for CacheKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CacheKey([redacted])")
    }
}

/// Derive a cache key from machine key, password, and provider ID.
///
/// The machine key binds the cache to this installation; the password binds
/// it to the user; the provider ID prevents cross-provider decryption.
pub fn derive_cache_key(
    machine_key: &[u8],
    password: &str,
    provider_id: &str,
) -> Result<CacheKey, ProviderError> {
    derive_store_key(machine_key, password, provider_id, StoreKind::Vault)
}

pub(crate) fn derive_store_key(
    machine_key: &[u8],
    password: &str,
    provider_id: &str,
    kind: StoreKind,
) -> Result<CacheKey, ProviderError> {
    let salt = Sha256::digest([kind.domain(), provider_id.as_bytes()].concat());
    derive_key(machine_key, password.as_bytes(), &salt)
}

fn derive_key(machine_key: &[u8], password: &[u8], salt: &[u8]) -> Result<CacheKey, ProviderError> {
    let _guard = crate::wasm_cred::KDF_LOCK
        .lock()
        .map_err(|_| ProviderError::Unavailable("Cache KDF unavailable".into()))?;
    let params = argon2::Params::new(64 * 1024, 3, 1, Some(64))
        .map_err(|_| ProviderError::Unavailable("Invalid cache KDF".into()))?;
    let mut memory = Zeroizing::new(vec![argon2::Block::default(); params.block_count()]);
    let argon = argon2::Argon2::new_with_secret(
        machine_key,
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    )
    .map_err(|_| ProviderError::Unavailable("Invalid cache KDF".into()))?;
    let mut key_bytes = Zeroizing::new([0u8; 64]);
    argon
        .hash_password_into_with_memory(password, salt, key_bytes.as_mut(), &mut memory)
        .map_err(|_| ProviderError::Unavailable("Cache key derivation failed".into()))?;

    Ok(CacheKey { data: key_bytes })
}

/// Encrypt an opaque blob and write the cache file to disk.
///
/// Returns the write timestamp on success.
pub fn write_cache_file(
    provider_id: &str,
    key: &CacheKey,
    plaintext: &[u8],
) -> Result<SystemTime, ProviderError> {
    write_store_file(provider_id, key, plaintext, StoreKind::Vault)
}

pub(crate) fn write_store_file(
    provider_id: &str,
    key: &CacheKey,
    plaintext: &[u8],
    kind: StoreKind,
) -> Result<SystemTime, ProviderError> {
    write_store_file_at(provider_id, key, plaintext, kind, SystemTime::now())
}

pub(crate) fn write_store_file_at(
    provider_id: &str,
    key: &CacheKey,
    plaintext: &[u8],
    kind: StoreKind,
    timestamp: SystemTime,
) -> Result<SystemTime, ProviderError> {
    if plaintext.len() > kind.max_bytes() - 128 {
        return Err(ProviderError::Unavailable("Cache too large".into()));
    }
    let path = store_file_path(provider_id, kind)?;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            ProviderError::Other(anyhow::anyhow!(
                "failed to create cache directory {}: {e}",
                parent.display()
            ))
        })?;
    }

    let timestamp = timestamp
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64;

    let mut iv = [0u8; 16];
    rand::rng().fill_bytes(&mut iv);

    let pad_len = 16 - (plaintext.len() % 16);
    let mut buf = Zeroizing::new(vec![0u8; plaintext.len() + pad_len]);
    buf[..plaintext.len()].copy_from_slice(plaintext);

    let encryptor = Aes256CbcEnc::new_from_slices(key.enc_key(), &iv)
        .map_err(|e| ProviderError::Other(anyhow::anyhow!("AES init: {e}")))?;
    let ciphertext = encryptor
        .encrypt_padded::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|e| ProviderError::Other(anyhow::anyhow!("AES encrypt: {e}")))?;

    let ct_len = ciphertext.len() as u32;

    let mac = compute_mac(key.mac_key(), CACHE_VERSION, timestamp, &iv, ciphertext)?;

    // Unpredictable same-directory temporary file, mode 0600, atomic replace.
    let parent = path
        .parent()
        .ok_or_else(|| ProviderError::Unavailable("Invalid cache path".into()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|_| ProviderError::Unavailable("Cannot create cache file".into()))?;
    tmp.write_all(&[CACHE_VERSION])
        .and_then(|()| tmp.write_all(&timestamp.to_be_bytes()))
        .and_then(|()| tmp.write_all(&iv))
        .and_then(|()| tmp.write_all(&ct_len.to_be_bytes()))
        .and_then(|()| tmp.write_all(ciphertext))
        .and_then(|()| tmp.write_all(&mac))
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|_| ProviderError::Unavailable("Cannot write cache file".into()))?;
    tmp.persist(&path)
        .map_err(|_| ProviderError::Unavailable("Cannot persist cache file".into()))?;

    info!(
        provider = %provider_id,
        path = %path.display(),
        size = ct_len,
        "wrote encrypted provider cache file"
    );

    Ok(SystemTime::now())
}

/// Read and decrypt the cache file.
///
/// Returns `(plaintext, cache_timestamp)` on success.
/// Returns `None` if no cache file exists.
///
/// # Errors
///
/// - `ProviderError::AuthFailed` — HMAC verification failed (wrong password
///   or tampered data).
/// - `ProviderError::Unavailable` — cache is older than `max_age`.
/// - `ProviderError::Other` — I/O or format errors.
pub fn read_cache_file(
    provider_id: &str,
    key: &CacheKey,
    max_age: Duration,
) -> Result<Option<CacheContents>, ProviderError> {
    read_store_file(provider_id, key, max_age, StoreKind::Vault)
}

pub(crate) fn read_store_file(
    provider_id: &str,
    key: &CacheKey,
    max_age: Duration,
    kind: StoreKind,
) -> Result<Option<CacheContents>, ProviderError> {
    read_store_file_at(provider_id, key, max_age, kind, SystemTime::now())
}

fn read_store_file_at(
    provider_id: &str,
    key: &CacheKey,
    max_age: Duration,
    kind: StoreKind,
    now: SystemTime,
) -> Result<Option<CacheContents>, ProviderError> {
    let path = store_file_path(provider_id, kind)?;

    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ProviderError::Unavailable("Cannot read cache file".into())),
    };
    let mut raw = Vec::new();
    file.take((kind.max_bytes() + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::Unavailable("Cannot read cache file".into()))?;
    if raw.len() > kind.max_bytes() {
        return Err(ProviderError::Unavailable("Cache too large".into()));
    }

    // Minimum size: version(1) + timestamp(8) + iv(16) + ct_len(4) + mac(32) = 61
    if raw.len() < 61 {
        return Err(ProviderError::Other(anyhow::anyhow!(
            "cache file too small ({} bytes)",
            raw.len()
        )));
    }

    let version = raw[0];
    if version != CACHE_VERSION {
        return Err(ProviderError::Other(anyhow::anyhow!(
            "unsupported cache version {version} (expected {CACHE_VERSION})"
        )));
    }

    let timestamp = i64::from_be_bytes(raw[1..9].try_into().expect("8-byte timestamp slice"));
    let iv: [u8; 16] = raw[9..25].try_into().expect("16-byte IV slice");
    let ct_len = u32::from_be_bytes(raw[25..29].try_into().expect("4-byte ct_len slice")) as usize;

    let expected_total = 1 + 8 + 16 + 4 + ct_len + 32;
    if raw.len() != expected_total {
        return Err(ProviderError::Other(anyhow::anyhow!(
            "cache file length mismatch: expected {expected_total}, got {}",
            raw.len()
        )));
    }

    let ciphertext = &raw[29..29 + ct_len];
    let stored_mac = &raw[29 + ct_len..29 + ct_len + 32];

    // Verify HMAC before decrypting.
    let computed_mac = compute_mac(key.mac_key(), version, timestamp, &iv, ciphertext)?;
    if !constant_time_eq(&computed_mac, stored_mac) {
        warn!(
            provider = %provider_id,
            "cache HMAC verification failed (wrong password or tampered data)"
        );
        return Err(ProviderError::AuthFailed);
    }

    let seconds = u64::try_from(timestamp)
        .map_err(|_| ProviderError::Unavailable("Invalid cache timestamp".into()))?;
    let cache_time = UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .ok_or_else(|| ProviderError::Unavailable("Invalid cache timestamp".into()))?;
    if cache_time > now + Duration::from_secs(300) {
        return Err(ProviderError::Unavailable("Invalid cache timestamp".into()));
    }
    let age = now.duration_since(cache_time).unwrap_or(Duration::ZERO);
    if !max_age.is_zero() && age > max_age {
        let days = age.as_secs() / 86400;
        let max_days = max_age.as_secs() / 86400;
        warn!(
            provider = %provider_id,
            age_days = days,
            max_days = max_days,
            "offline cache expired"
        );
        return Err(ProviderError::OfflineCacheExpired {
            age_days: days,
            max_days,
        });
    }

    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let decryptor = Aes256CbcDec::new_from_slices(key.enc_key(), &iv)
        .map_err(|e| ProviderError::Other(anyhow::anyhow!("AES init: {e}")))?;
    let plaintext = decryptor
        .decrypt_padded::<Pkcs7>(&mut buf)
        .map_err(|e| ProviderError::Other(anyhow::anyhow!("AES decrypt: {e}")))?;

    let result = Zeroizing::new(plaintext.to_vec());

    debug!(
        provider = %provider_id,
        cache_age_secs = age.as_secs(),
        "read encrypted provider cache file"
    );

    Ok(Some((result, cache_time)))
}

/// Delete the cache file for a provider.
///
/// Called when a provider is detached.  Returns `true` if a file was removed.
pub fn delete_cache_file(provider_id: &str) -> Result<bool, ProviderError> {
    delete_store_file(provider_id, StoreKind::Vault)
}

pub(crate) fn delete_store_file(provider_id: &str, kind: StoreKind) -> Result<bool, ProviderError> {
    let path = store_file_path(provider_id, kind)?;
    let removed = match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(anyhow::Error::from(error).into()),
    };
    if let Some(parent) = path.parent() {
        match std::fs::File::open(parent) {
            Ok(dir) => dir.sync_all().map_err(anyhow::Error::from)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(anyhow::Error::from(e).into()),
        }
    }
    Ok(removed)
}

/// Resolve an unscoped v0.1.0 vault snapshot; reject scoped IDs and paths.
pub fn legacy_vault_path(provider_id: &str) -> Result<PathBuf, ProviderError> {
    if !fits_legacy_filename(provider_id, ".bin") {
        return Err(ProviderError::InvalidInput(
            "Invalid legacy provider ID".into(),
        ));
    }
    store_file_path(provider_id, StoreKind::Vault)
}

/// Return the path to the cache file for a provider.
#[cfg(test)]
fn cache_file_path(provider_id: &str) -> Result<PathBuf, ProviderError> {
    store_file_path(provider_id, StoreKind::Vault)
}

fn scoped_store_directory(kind: StoreKind) -> Result<PathBuf, ProviderError> {
    Ok(data_directory()?.join("scoped").join(kind.directory()))
}

pub(crate) fn has_scoped_vault_snapshots() -> Result<bool, ProviderError> {
    let entries = match std::fs::read_dir(scoped_store_directory(StoreKind::Vault)?) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(anyhow::Error::from(error).into()),
    };
    for entry in entries {
        let name = entry.map_err(anyhow::Error::from)?.file_name();
        if name
            .as_encoded_bytes()
            .strip_suffix(b".bin")
            .is_some_and(|key| key.len() == 64 && key.iter().all(u8::is_ascii_hexdigit))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn store_file_path(
    provider_id: &str,
    kind: StoreKind,
) -> Result<PathBuf, ProviderError> {
    let (root, name) = if let Some(key) = provider_id.strip_prefix("scoped:") {
        if !matches!(key.len(), 32 | 64) || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ProviderError::InvalidInput(
                "Invalid scoped cache ID".into(),
            ));
        }
        (scoped_store_directory(kind)?, key)
    } else {
        validate_provider_id(provider_id)?;
        (data_directory()?.join(kind.directory()), provider_id)
    };
    Ok(root.join(format!("{name}.bin")))
}

// Linux limits each filename component to 255 bytes, including its extension.
const MAX_FILENAME_BYTES: usize = 255;

pub(crate) fn fits_legacy_filename(id: &str, suffix: &str) -> bool {
    id.len() <= MAX_FILENAME_BYTES - suffix.len() && validate_provider_id(id).is_ok()
}

pub(crate) fn validate_provider_id(provider_id: &str) -> Result<(), ProviderError> {
    if provider_id.is_empty()
        || !provider_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err(ProviderError::InvalidInput(
            "Invalid cache provider ID".into(),
        ));
    }
    Ok(())
}

pub(crate) fn data_directory() -> Result<PathBuf, ProviderError> {
    let base = if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        PathBuf::from(xdg)
    } else if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".local/share")
    } else {
        return Err(ProviderError::Other(anyhow::anyhow!(
            "cannot locate cache directory: neither XDG_DATA_HOME nor HOME is set"
        )));
    };
    Ok(base.join("rosec"))
}

/// Compute HMAC-SHA256(key, version || timestamp || iv || ciphertext).
fn compute_mac(
    mac_key: &[u8; 32],
    version: u8,
    timestamp: i64,
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<[u8; 32], ProviderError> {
    let mut hmac = HmacSha256::new_from_slice(mac_key)
        .map_err(|e| ProviderError::Other(anyhow::anyhow!("HMAC init: {e}")))?;
    hmac.update(&[version]);
    hmac.update(&timestamp.to_be_bytes());
    hmac.update(iv);
    hmac.update(ciphertext);
    Ok(hmac.finalize().into_bytes().into())
}

/// Constant-time comparison to prevent timing attacks on MAC verification.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn cache_paths_reject_traversal() {
        for id in ["", "../outside", "a/b", "/tmp/outside", "a\\b"] {
            assert!(cache_file_path(id).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn cache_write_does_not_follow_predictable_temp_symlink() {
        with_tmp_home(|| {
            let path = cache_file_path("symlink").unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let victim = path.with_extension("victim");
            std::fs::write(&victim, b"untouched").unwrap();
            std::os::unix::fs::symlink(&victim, path.with_extension("tmp")).unwrap();
            let key = CacheKey {
                data: Zeroizing::new([5; 64]),
            };
            write_cache_file("symlink", &key, b"secret").unwrap();
            assert_eq!(std::fs::read(victim).unwrap(), b"untouched");
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        });
    }

    #[test]
    fn oversized_cache_is_rejected_before_decryption() {
        with_tmp_home(|| {
            let path = cache_file_path("oversized").unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let file = std::fs::File::create(path).unwrap();
            file.set_len((MAX_CACHE_BYTES + 1) as u64).unwrap();
            let key = CacheKey {
                data: Zeroizing::new([5; 64]),
            };
            assert!(read_cache_file("oversized", &key, DEFAULT_MAX_CACHE_AGE).is_err());
        });
    }

    pub(crate) fn with_tmp_home(f: impl FnOnce()) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = std::env::temp_dir().join(format!("rosec-cache-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let _guard = crate::TEST_ENV_MUTEX.lock().unwrap();
        let previous = std::env::var_os("XDG_DATA_HOME");
        unsafe { std::env::set_var("XDG_DATA_HOME", &tmp) };
        f();
        if let Some(previous) = previous {
            unsafe { std::env::set_var("XDG_DATA_HOME", previous) };
        } else {
            unsafe { std::env::remove_var("XDG_DATA_HOME") };
        }
        drop(_guard);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn test_machine_key() -> Vec<u8> {
        vec![0x42u8; 32]
    }

    #[test]
    fn derive_key_deterministic() {
        let k1 = derive_cache_key(&test_machine_key(), "hunter2", "my-provider").unwrap();
        let k2 = derive_cache_key(&test_machine_key(), "hunter2", "my-provider").unwrap();
        assert_eq!(k1.data.as_ref(), k2.data.as_ref());
    }

    #[test]
    fn derive_key_different_password() {
        let k1 = derive_cache_key(&test_machine_key(), "pass1", "prov").unwrap();
        let k2 = derive_cache_key(&test_machine_key(), "pass2", "prov").unwrap();
        assert_ne!(k1.data.as_ref(), k2.data.as_ref());
    }

    #[test]
    fn derive_key_different_provider() {
        let k1 = derive_cache_key(&test_machine_key(), "pass", "prov-a").unwrap();
        let k2 = derive_cache_key(&test_machine_key(), "pass", "prov-b").unwrap();
        assert_ne!(k1.data.as_ref(), k2.data.as_ref());
    }

    #[test]
    fn derive_key_different_machine() {
        let mk1 = vec![0x01u8; 32];
        let mk2 = vec![0x02u8; 32];
        let k1 = derive_cache_key(&mk1, "pass", "prov").unwrap();
        let k2 = derive_cache_key(&mk2, "pass", "prov").unwrap();
        assert_ne!(k1.data.as_ref(), k2.data.as_ref());
    }

    #[test]
    fn write_read_roundtrip() {
        with_tmp_home(|| {
            let key = derive_cache_key(&test_machine_key(), "pw", "test-prov").unwrap();
            let plaintext = b"opaque cache blob from guest";
            let before = SystemTime::now();
            let write_time = write_cache_file("test-prov", &key, plaintext).unwrap();

            let (recovered, cache_time) = read_cache_file("test-prov", &key, DEFAULT_MAX_CACHE_AGE)
                .unwrap()
                .unwrap();
            assert_eq!(recovered.as_slice(), plaintext);
            // The stored timestamp has whole-second precision and precedes
            // sync_all, which can take seconds on a busy build filesystem.
            let seconds = |t: SystemTime| t.duration_since(UNIX_EPOCH).unwrap().as_secs();
            assert!((seconds(before)..=seconds(write_time)).contains(&seconds(cache_time)));
        });
    }

    #[test]
    fn wrong_password_fails_hmac() {
        with_tmp_home(|| {
            let key_good = derive_cache_key(&test_machine_key(), "correct", "prov").unwrap();
            let key_bad = derive_cache_key(&test_machine_key(), "wrong", "prov").unwrap();
            write_cache_file("prov", &key_good, b"secret").unwrap();

            let err = read_cache_file("prov", &key_bad, DEFAULT_MAX_CACHE_AGE).unwrap_err();
            assert!(
                matches!(err, ProviderError::AuthFailed),
                "expected AuthFailed, got {err:?}"
            );
        });
    }

    #[test]
    fn different_machine_fails_hmac() {
        with_tmp_home(|| {
            let mk1 = vec![0x01u8; 32];
            let mk2 = vec![0x02u8; 32];
            let key1 = derive_cache_key(&mk1, "pw", "prov").unwrap();
            let key2 = derive_cache_key(&mk2, "pw", "prov").unwrap();
            write_cache_file("prov", &key1, b"data").unwrap();

            let err = read_cache_file("prov", &key2, DEFAULT_MAX_CACHE_AGE).unwrap_err();
            assert!(matches!(err, ProviderError::AuthFailed));
        });
    }

    #[test]
    fn cache_expires_after_the_maximum_age() {
        with_tmp_home(|| {
            let key = CacheKey {
                data: Zeroizing::new([5; 64]),
            };
            let written_at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
            let kind = StoreKind::Vault;
            write_store_file_at("prov", &key, b"test snapshot", kind, written_at).unwrap();

            let boundary = written_at + DEFAULT_MAX_CACHE_AGE;
            let tick = Duration::from_nanos(1);
            for now in [boundary - tick, boundary] {
                let (_, timestamp) =
                    read_store_file_at("prov", &key, DEFAULT_MAX_CACHE_AGE, kind, now)
                        .unwrap()
                        .unwrap();
                assert_eq!(timestamp, written_at);
            }

            let now = boundary + tick;
            let error =
                read_store_file_at("prov", &key, DEFAULT_MAX_CACHE_AGE, kind, now).unwrap_err();
            assert!(matches!(error, ProviderError::OfflineCacheExpired { .. }));
            assert!(
                read_store_file_at("prov", &key, Duration::ZERO, kind, now)
                    .unwrap()
                    .is_some()
            );
        });
    }

    #[test]
    fn tampered_ciphertext_fails_hmac() {
        with_tmp_home(|| {
            let key = derive_cache_key(&test_machine_key(), "pw", "prov").unwrap();
            write_cache_file("prov", &key, b"data").unwrap();

            // Tamper with the cache file.
            let path = cache_file_path("prov").unwrap();
            let mut raw = std::fs::read(&path).unwrap();
            // Flip a byte in the ciphertext region (after version+timestamp+iv+ct_len = 29 bytes).
            if raw.len() > 30 {
                raw[30] ^= 0xFF;
            }
            std::fs::write(&path, &raw).unwrap();

            let err = read_cache_file("prov", &key, DEFAULT_MAX_CACHE_AGE).unwrap_err();
            assert!(matches!(err, ProviderError::AuthFailed));
        });
    }

    #[test]
    fn missing_cache_returns_none() {
        with_tmp_home(|| {
            let key = derive_cache_key(&test_machine_key(), "pw", "prov").unwrap();
            assert!(
                read_cache_file("prov", &key, DEFAULT_MAX_CACHE_AGE)
                    .unwrap()
                    .is_none()
            );
        });
    }

    #[test]
    fn delete_cache_file_removes_it() {
        with_tmp_home(|| {
            let key = derive_cache_key(&test_machine_key(), "pw", "prov").unwrap();
            write_cache_file("prov", &key, b"data").unwrap();
            assert!(delete_cache_file("prov").unwrap());
            assert!(
                read_cache_file("prov", &key, DEFAULT_MAX_CACHE_AGE)
                    .unwrap()
                    .is_none()
            );
            // Second delete returns false (already gone).
            assert!(!delete_cache_file("prov").unwrap());
        });
    }

    #[test]
    fn different_providers_isolated() {
        with_tmp_home(|| {
            let key_a = derive_cache_key(&test_machine_key(), "pw", "prov-a").unwrap();
            let key_b = derive_cache_key(&test_machine_key(), "pw", "prov-b").unwrap();
            write_cache_file("prov-a", &key_a, b"data-a").unwrap();
            write_cache_file("prov-b", &key_b, b"data-b").unwrap();

            let (a, _) = read_cache_file("prov-a", &key_a, DEFAULT_MAX_CACHE_AGE)
                .unwrap()
                .unwrap();
            let (b, _) = read_cache_file("prov-b", &key_b, DEFAULT_MAX_CACHE_AGE)
                .unwrap()
                .unwrap();
            assert_eq!(a.as_slice(), b"data-a");
            assert_eq!(b.as_slice(), b"data-b");
        });
    }

    #[test]
    fn large_blob_roundtrip() {
        with_tmp_home(|| {
            let key = derive_cache_key(&test_machine_key(), "pw", "prov").unwrap();
            // ~1 MB blob to simulate a real vault cache.
            let large = vec![0xABu8; 1_000_000];
            write_cache_file("prov", &key, &large).unwrap();
            let (recovered, _) = read_cache_file("prov", &key, DEFAULT_MAX_CACHE_AGE)
                .unwrap()
                .unwrap();
            assert_eq!(recovered.as_slice(), large.as_slice());
        });
    }
}
