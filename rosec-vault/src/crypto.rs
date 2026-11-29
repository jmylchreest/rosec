use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use aes_gcm::{
    Aes256Gcm, KeyInit as GcmKeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::prelude::{BASE64_STANDARD, Engine};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::Rng;
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::types::{KdfAlgorithm, KdfParams, WrappingEntry};

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

const KEY_LEN: usize = 32;
const IV_LEN: usize = 16;
const MAC_KEY_LEN: usize = 32;
const GCM_NONCE_LEN: usize = 12;
const WRAP_AAD: &[u8] = b"rosec-vault-key-v2";
const DATA_AAD: &[u8] = b"rosec-vault-data-v4";
pub(crate) const MAX_ARGON2_MEMORY_KIB: u32 = 65_536;
pub(crate) const MAX_ARGON2_TIME_COST: u32 = 10;
pub(crate) const MAX_ARGON2_PARALLELISM: u32 = 8;

/// Errors from cryptographic operations within the vault.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid base64 in KDF salt: {0}")]
    InvalidSalt(#[from] base64::DecodeError),
    #[error("HKDF expand failed: {0}")]
    HkdfExpand(hkdf::InvalidLength),
    #[error("HMAC key setup failed")]
    HmacKey,
    #[error("decryption failed")]
    Decryption,
    #[error("invalid password KDF parameters")]
    InvalidKdfParameters,
    #[error("authenticated encryption failed")]
    Aead,
}

/// Derive a 32-byte key using the KDF identified by the versioned parameters.
///
/// Returns `CryptoError::InvalidSalt` if the KDF salt is not valid base64.
pub fn derive_key(
    password: &[u8],
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    // Avoid allocating based on an attacker-controlled, arbitrarily long salt
    // string before checking the decoded length.
    if !(24..=88).contains(&kdf.salt.len()) {
        return Err(CryptoError::InvalidKdfParameters);
    }
    let salt = Zeroizing::new(BASE64_STANDARD.decode(&kdf.salt)?);
    if !(16..=64).contains(&salt.len()) {
        return Err(CryptoError::InvalidKdfParameters);
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    match kdf.algorithm {
        KdfAlgorithm::Pbkdf2Sha256 => {
            if !(1..=2_000_000).contains(&kdf.iterations)
                || kdf.memory_kib != 0
                || kdf.parallelism != 0
            {
                return Err(CryptoError::InvalidKdfParameters);
            }
            pbkdf2_hmac::<Sha256>(password, &salt[..], kdf.iterations, &mut *key);
        }
        KdfAlgorithm::Argon2id => {
            if !(1..=MAX_ARGON2_TIME_COST).contains(&kdf.iterations)
                || !(8..=MAX_ARGON2_MEMORY_KIB).contains(&kdf.memory_kib)
                || !(1..=MAX_ARGON2_PARALLELISM).contains(&kdf.parallelism)
                || kdf.memory_kib < 8 * kdf.parallelism
            {
                return Err(CryptoError::InvalidKdfParameters);
            }
            let params = argon2::Params::new(
                kdf.memory_kib,
                kdf.iterations,
                kdf.parallelism,
                Some(KEY_LEN),
            )
            .map_err(|_| CryptoError::InvalidKdfParameters)?;
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password_into(password, &salt[..], &mut *key)
                .map_err(|_| CryptoError::InvalidKdfParameters)?;
        }
    }
    Ok(key)
}

/// Derive a MAC key from an encryption key using HKDF-SHA256.
///
/// Uses a domain-specific salt for strong domain separation between the
/// encryption key and the MAC key.
pub fn derive_mac_key(encryption_key: &[u8]) -> Result<Zeroizing<[u8; MAC_KEY_LEN]>, CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(Some(b"rosec-vault-mac-v1"), encryption_key);
    let mut mac_key = Zeroizing::new([0u8; MAC_KEY_LEN]);
    hkdf.expand(b"mac key", &mut *mac_key)
        .map_err(CryptoError::HkdfExpand)?;
    Ok(mac_key)
}

/// Generate a random 32-byte vault key.
pub fn generate_vault_key() -> Zeroizing<[u8; KEY_LEN]> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    rand::rng().fill_bytes(&mut *key);
    key
}

/// Create a wrapping entry that protects the vault key with a password.
///
/// Derives an Argon2id key and wraps the vault key with AES-256-GCM.
pub fn wrap_vault_key(
    vault_key: &[u8; KEY_LEN],
    password: &[u8],
    label: Option<String>,
) -> Result<WrappingEntry, CryptoError> {
    let kdf = KdfParams::new_random();
    let wrapping_key = derive_key(password, &kdf)?;
    let wrapped = encrypt_gcm(vault_key, &*wrapping_key, WRAP_AAD)?;

    Ok(WrappingEntry {
        id: Uuid::new_v4().to_string(),
        label,
        kdf,
        wrap_version: 2,
        wrapped_vault_key: BASE64_STANDARD.encode(&wrapped),
        wrapped_key_hmac: String::new(),
    })
}

/// Try to unwrap the vault key from a wrapping entry using a password.
///
/// Returns `Ok(Some(vault_key))` if the password is correct,
/// `Ok(None)` if the password is wrong, or `Err` on a crypto setup failure.
pub fn unwrap_vault_key(
    entry: &WrappingEntry,
    password: &[u8],
) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, CryptoError> {
    let wrapping_key = derive_key(password, &entry.kdf)?;
    let wrapped_bytes = entry.wrapped_vault_key_bytes();
    let decrypted = match entry.wrap_version {
        1 => {
            let wrapping_mac_key = derive_mac_key(&*wrapping_key)?;
            let expected_hmac = entry.wrapped_key_hmac_bytes();
            if !verify_hmac(&*wrapping_mac_key, &wrapped_bytes, &expected_hmac)? {
                return Ok(None);
            }
            decrypt(&wrapped_bytes, &*wrapping_key).map_err(|_| CryptoError::Decryption)
        }
        2 => decrypt_gcm(&wrapped_bytes, &*wrapping_key, WRAP_AAD),
        _ => return Err(CryptoError::InvalidKdfParameters),
    };
    let decrypted = match decrypted {
        Ok(d) => d,
        Err(_) => return Ok(None),
    };

    if decrypted.len() != KEY_LEN {
        return Ok(None);
    }

    let mut vault_key = Zeroizing::new([0u8; KEY_LEN]);
    vault_key.copy_from_slice(&decrypted);
    Ok(Some(vault_key))
}

/// Encrypt new-format vault data with AES-256-GCM. The returned bytes are
/// nonce || ciphertext || authentication tag.
pub fn encrypt_v4(plaintext: &[u8], key: &[u8; KEY_LEN]) -> Result<Vec<u8>, CryptoError> {
    encrypt_gcm(plaintext, key, DATA_AAD)
}

/// Decrypt new-format vault data. Authentication failure never returns
/// plaintext.
pub fn decrypt_v4(encrypted: &[u8], key: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    decrypt_gcm(encrypted, key, DATA_AAD).map_err(|_| CryptoError::Aead)
}

fn encrypt_gcm(plaintext: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Aead)?;
    let nonce_bytes = rand::random::<[u8; GCM_NONCE_LEN]>();
    let nonce = Nonce::try_from(nonce_bytes.as_slice()).map_err(|_| CryptoError::Aead)?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)?;
    let mut out = Vec::with_capacity(GCM_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_gcm(
    encrypted: &[u8],
    key: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if encrypted.len() < GCM_NONCE_LEN + 16 {
        return Err(CryptoError::Decryption);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Aead)?;
    let (nonce, ciphertext) = encrypted.split_at(GCM_NONCE_LEN);
    let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::Aead)?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Aead)
}

/// Encrypt plaintext with AES-256-CBC. Returns IV || ciphertext.
pub fn encrypt(plaintext: &[u8], key: &[u8; KEY_LEN]) -> Vec<u8> {
    let iv = rand::random::<[u8; IV_LEN]>();
    let cipher = Aes256CbcEnc::new(key.into(), (&iv).into());
    let ciphertext = cipher.encrypt_padded_vec::<Pkcs7>(plaintext);

    let mut result = Vec::with_capacity(IV_LEN + ciphertext.len());
    result.extend_from_slice(&iv);
    result.extend(ciphertext);
    result
}

/// Decrypt AES-256-CBC ciphertext. Input is IV || ciphertext.
///
/// Returns the plaintext wrapped in `Zeroizing` so it is scrubbed on drop.
pub fn decrypt(encrypted: &[u8], key: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if encrypted.len() < IV_LEN {
        return Err("encrypted data too short");
    }

    let (iv, ciphertext) = encrypted.split_at(IV_LEN);
    let cipher = Aes256CbcDec::new_from_slices(key, iv).map_err(|_| "invalid key or IV length")?;

    cipher
        .decrypt_padded_vec::<Pkcs7>(ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| "decryption failed")
}

/// Compute HMAC-SHA256 over `data` using `mac_key`.
pub fn compute_hmac(mac_key: &[u8], data: &[u8]) -> Result<[u8; 32], CryptoError> {
    let mut mac = HmacSha256::new_from_slice(mac_key).map_err(|_| CryptoError::HmacKey)?;
    mac.update(data);
    let result = mac.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&result.into_bytes());
    Ok(output)
}

/// Verify HMAC-SHA256 over data (constant-time comparison).
pub fn verify_hmac(mac_key: &[u8], data: &[u8], expected: &[u8]) -> Result<bool, CryptoError> {
    if expected.len() != 32 {
        return Ok(false);
    }

    let mut mac = HmacSha256::new_from_slice(mac_key).map_err(|_| CryptoError::HmacKey)?;
    mac.update(data);
    Ok(mac.verify_slice(expected).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = [0u8; 32];
        let plaintext = b"hello, world!";
        let encrypted = encrypt(plaintext, &key);
        let decrypted = decrypt(&encrypted, &key).unwrap();
        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn decrypt_fails_with_wrong_key() {
        let key = [0u8; 32];
        let wrong_key = [1u8; 32];
        let plaintext = b"hello, world!";
        let encrypted = encrypt(plaintext, &key);
        assert!(decrypt(&encrypted, &wrong_key).is_err());
    }

    #[test]
    fn hmac_verification_succeeds() {
        let mac_key = [0u8; 32];
        let data = b"test data";
        let hmac = compute_hmac(&mac_key, data).unwrap();
        assert!(verify_hmac(&mac_key, data, &hmac).unwrap());
    }

    #[test]
    fn hmac_verification_fails_with_wrong_key() {
        let mac_key = [0u8; 32];
        let wrong_key = [1u8; 32];
        let data = b"test data";
        let hmac = compute_hmac(&mac_key, data).unwrap();
        assert!(!verify_hmac(&wrong_key, data, &hmac).unwrap());
    }

    #[test]
    fn hmac_verification_fails_with_tampered_data() {
        let mac_key = [0u8; 32];
        let data = b"test data";
        let hmac = compute_hmac(&mac_key, data).unwrap();
        assert!(!verify_hmac(&mac_key, b"tampered", &hmac).unwrap());
    }

    #[test]
    fn derive_key_produces_deterministic_result() {
        let kdf = KdfParams {
            algorithm: KdfAlgorithm::Pbkdf2Sha256,
            salt: BASE64_STANDARD.encode([0u8; 32]),
            iterations: 1000,
            memory_kib: 0,
            parallelism: 0,
        };
        let password = b"password";
        let key1 = derive_key(password, &kdf).unwrap();
        let key2 = derive_key(password, &kdf).unwrap();
        assert_eq!(*key1, *key2);
    }

    #[test]
    fn derive_key_rejects_invalid_salt() {
        let kdf = KdfParams {
            algorithm: KdfAlgorithm::Pbkdf2Sha256,
            salt: "not-valid-base64!!!".to_string(),
            iterations: 1000,
            memory_kib: 0,
            parallelism: 0,
        };
        assert!(derive_key(b"password", &kdf).is_err());
    }

    #[test]
    fn argon2id_derivation_is_deterministic_and_bounded() {
        let kdf = KdfParams {
            algorithm: KdfAlgorithm::Argon2id,
            salt: BASE64_STANDARD.encode([7u8; 32]),
            iterations: 2,
            memory_kib: 19_456,
            parallelism: 1,
        };
        let first = derive_key(b"password", &kdf).unwrap();
        let second = derive_key(b"password", &kdf).unwrap();
        assert_eq!(*first, *second);
        let mut invalid = kdf;
        invalid.memory_kib = MAX_ARGON2_MEMORY_KIB + 1;
        assert!(matches!(
            derive_key(b"password", &invalid),
            Err(CryptoError::InvalidKdfParameters)
        ));
    }

    #[test]
    fn legacy_kdf_parameters_deserialize_with_legacy_defaults() {
        let params: KdfParams = serde_json::from_str(
            r#"{"salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","iterations":200000}"#,
        )
        .unwrap();
        assert_eq!(params.algorithm, KdfAlgorithm::Pbkdf2Sha256);
        assert_eq!(params.memory_kib, 0);
        assert_eq!(params.parallelism, 0);
    }

    #[test]
    fn gcm_authenticates_vault_data_and_key_wrapping() {
        let key = [42u8; 32];
        let ciphertext = encrypt_v4(b"vault data", &key).unwrap();
        assert_eq!(
            decrypt_v4(&ciphertext, &key).unwrap().as_slice(),
            b"vault data"
        );
        let mut tampered = ciphertext.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decrypt_v4(&tampered, &key).is_err());
        assert!(decrypt_v4(&ciphertext, &[9u8; 32]).is_err());

        let wrapped = encrypt_gcm(&key, &[8u8; 32], WRAP_AAD).unwrap();
        assert_eq!(
            decrypt_gcm(&wrapped, &[8u8; 32], WRAP_AAD)
                .unwrap()
                .as_slice(),
            &key
        );
        assert!(decrypt_gcm(&wrapped, &[8u8; 32], DATA_AAD).is_err());
    }

    #[test]
    fn aes_256_gcm_matches_nist_zero_length_vector() {
        // NIST SP 800-38D, AES-256-GCM with a zero key/nonce, empty plaintext
        // and empty AAD. The stored wire format prepends the 12-byte nonce.
        let mut vector = vec![0u8; GCM_NONCE_LEN];
        vector.extend_from_slice(&[
            0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
            0x73, 0x8b,
        ]);
        assert!(
            decrypt_gcm(&vector, &[0u8; KEY_LEN], &[])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn derive_mac_key_produces_deterministic_result() {
        let enc_key = [0u8; 32];
        let mac1 = derive_mac_key(&enc_key).unwrap();
        let mac2 = derive_mac_key(&enc_key).unwrap();
        assert_eq!(*mac1, *mac2);
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let vault_key = generate_vault_key();
        let password = b"test-password";

        let entry = wrap_vault_key(&vault_key, password, Some("test".to_string())).unwrap();
        let unwrapped = unwrap_vault_key(&entry, password).unwrap();

        assert!(unwrapped.is_some());
        assert_eq!(*unwrapped.unwrap(), *vault_key);
    }

    #[test]
    fn unwrap_fails_with_wrong_password() {
        let vault_key = generate_vault_key();
        let password = b"correct-password";
        let wrong = b"wrong-password";

        let entry = wrap_vault_key(&vault_key, password, None).unwrap();
        let unwrapped = unwrap_vault_key(&entry, wrong).unwrap();

        assert!(unwrapped.is_none());
    }

    #[test]
    fn multiple_wrapping_entries_same_vault_key() {
        let vault_key = generate_vault_key();
        let pw1 = b"password-one";
        let pw2 = b"password-two";

        let entry1 = wrap_vault_key(&vault_key, pw1, Some("master".to_string())).unwrap();
        let entry2 = wrap_vault_key(&vault_key, pw2, Some("login".to_string())).unwrap();

        let unwrapped1 = unwrap_vault_key(&entry1, pw1).unwrap().unwrap();
        let unwrapped2 = unwrap_vault_key(&entry2, pw2).unwrap().unwrap();

        assert_eq!(*unwrapped1, *vault_key);
        assert_eq!(*unwrapped2, *vault_key);

        // Cross-password should fail
        assert!(unwrap_vault_key(&entry1, pw2).unwrap().is_none());
        assert!(unwrap_vault_key(&entry2, pw1).unwrap().is_none());
    }
}
