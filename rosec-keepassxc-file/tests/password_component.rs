//! End-to-end coverage for the typed precomputed-password-component API:
//! a KDBX database protected by password + key file must open with the
//! 32-byte component `SHA-256(UTF-8(password))` and the key file read
//! separately — exactly how the host opens the live database after a
//! login-password slot unwrap.
//!
//! Run with: cargo test --features fixture-generation --test password_component

use std::io::Cursor;

use keepass::{Database, DatabaseKey, PasswordComponent, config::KdfConfig, db::fields};
use sha2::{Digest, Sha256};

const DB_PASSWORD: &str = "db-secret-not-the-login-password";

fn build_kdbx() -> Vec<u8> {
    let mut db = Database::new();
    // Cheap KDF so the test stays fast.
    db.config.kdf_config = KdfConfig::Aes { rounds: 10 };
    db.root_mut()
        .add_entry()
        .set_unprotected(fields::TITLE, "component-test");
    let mut buf = Vec::new();
    db.save(
        &mut Cursor::new(&mut buf),
        DatabaseKey::new().with_password(DB_PASSWORD),
    )
    .unwrap();
    buf
}

fn key_file_bytes() -> Vec<u8> {
    // A raw 32-byte key file is used verbatim as the keyfile key element.
    (0u8..32).collect()
}

fn open(bytes: &[u8], key: DatabaseKey) -> Result<Database, keepass::error::DatabaseOpenError> {
    Database::open(&mut Cursor::new(bytes.to_vec()), key)
}

#[test]
fn password_component_matches_sha256_of_utf8_password() {
    let component = PasswordComponent::from_password(DB_PASSWORD);
    let expected: [u8; 32] = Sha256::digest(DB_PASSWORD.as_bytes()).into();
    assert_eq!(component.as_bytes(), &expected);
}

#[test]
fn component_opens_password_only_database_like_password() {
    let bytes = build_kdbx();
    let control = open(&bytes, DatabaseKey::new().with_password(DB_PASSWORD)).unwrap();
    let component = PasswordComponent::from_password(DB_PASSWORD);
    let via_component = open(
        &bytes,
        DatabaseKey::new().with_precomputed_password_component(&component),
    )
    .unwrap();
    assert_eq!(
        control.iter_all_entries().count(),
        via_component.iter_all_entries().count()
    );
}

#[test]
fn wrong_component_is_rejected() {
    let bytes = build_kdbx();
    let wrong = PasswordComponent::from_password("not-the-password");
    assert!(
        open(
            &bytes,
            DatabaseKey::new().with_precomputed_password_component(&wrong)
        )
        .is_err()
    );
}

#[test]
fn component_combines_with_key_file() {
    let mut db = Database::new();
    db.config.kdf_config = KdfConfig::Aes { rounds: 10 };
    db.root_mut()
        .add_entry()
        .set_unprotected(fields::TITLE, "pw+keyfile");
    let key_file = key_file_bytes();
    let mut buf = Vec::new();
    db.save(
        &mut Cursor::new(&mut buf),
        DatabaseKey::new()
            .with_password(DB_PASSWORD)
            .with_keyfile(&mut Cursor::new(key_file.clone()))
            .unwrap(),
    )
    .unwrap();
    let bytes = buf;

    // Control: plaintext password + key file.
    let control = open(
        &bytes,
        DatabaseKey::new()
            .with_password(DB_PASSWORD)
            .with_keyfile(&mut Cursor::new(key_file.clone()))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(control.iter_all_entries().count(), 1);

    // Component + key file read separately must produce the same composite key.
    let component = PasswordComponent::from_password(DB_PASSWORD);
    let via_component = open(
        &bytes,
        DatabaseKey::new()
            .with_precomputed_password_component(&component)
            .with_keyfile(&mut Cursor::new(key_file.clone()))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(via_component.iter_all_entries().count(), 1);

    // Missing key file must fail even with the correct component.
    assert!(
        open(
            &bytes,
            DatabaseKey::new().with_precomputed_password_component(&component)
        )
        .is_err()
    );
    // Wrong key file must fail even with the correct component.
    let wrong_key_file: Vec<u8> = (32u8..64).collect();
    assert!(
        open(
            &bytes,
            DatabaseKey::new()
                .with_precomputed_password_component(&component)
                .with_keyfile(&mut Cursor::new(wrong_key_file))
                .unwrap()
        )
        .is_err()
    );
    // Component alone must not open a password+keyfile database, and the
    // password alone must not either.
    assert!(open(&bytes, DatabaseKey::new().with_password(DB_PASSWORD)).is_err());
}
