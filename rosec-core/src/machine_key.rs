//! Per-installation machine key.
//!
//! A random 32-byte seed generated once on first use and stored at:
//! ```text
//! $XDG_DATA_HOME/rosec/machine-key   (default: ~/.local/share/rosec/machine-key)
//! ```
//! The file is created with mode `0600`.  It is used to derive provider-specific
//! encryption keys so that credentials stored by token-based providers (e.g.
//! Bitwarden Secrets Manager) can be decrypted without any user interaction.
//!
//! # Security model
//!
//! This key protects stored credentials with the same level of security as the
//! user's home directory.  It is appropriate for providers that already store a
//! machine account credential (not a user master password) — if an attacker can
//! read `~/.local/share/rosec/`, they already have access to the encrypted token
//! file, and both are protected only by filesystem permissions.

use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

use rand::Rng;
use zeroize::Zeroizing;

/// Load the machine key seed, generating and persisting it if absent.
///
/// Returns a 32-byte zeroizing buffer.
pub fn load_or_create() -> Result<Zeroizing<Vec<u8>>, String> {
    let result = load_or_create_inner();
    match &result {
        Ok(_) => clear_reported_error(),
        Err(error) => report_error_once(error),
    }
    result
}

fn load_or_create_inner() -> Result<Zeroizing<Vec<u8>>, String> {
    let path = machine_key_path()?;
    let parent = path
        .parent()
        .ok_or_else(|| "machine key path has no parent directory".to_string())?;
    ensure_private_directory(parent)?;
    let directory = open_private_directory(parent)?;

    loop {
        match read_existing(&directory, &path) {
            Ok(bytes) => {
                if bytes.len() != 32 {
                    return Err(format!(
                        "machine key at {} has unexpected length {} (expected 32)",
                        path.display(),
                        bytes.len()
                    ));
                }
                return Ok(bytes);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut seed = Zeroizing::new(vec![0u8; 32]);
                rand::rng().fill_bytes(&mut seed);
                if write_secret(&directory, &path, &seed)? {
                    return Ok(seed);
                }
                // Another process published the key first. Read its value on
                // the next iteration rather than replacing it.
            }
            Err(error) => {
                return Err(format!(
                    "machine key at {} is unusable: {error}",
                    path.display()
                ));
            }
        }
    }
}

// Report an unchanged failure once. A successful load re-arms reporting.
static REPORTED_ERROR: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn report_error_once(error: &str) {
    let mut reported = REPORTED_ERROR
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if reported.as_deref() != Some(error) {
        tracing::warn!(error = %error, "machine key unavailable; operations that require it will fail until it is repaired");
        *reported = Some(error.to_owned());
    }
}

fn clear_reported_error() {
    let Some(reported) = REPORTED_ERROR.get() else {
        return;
    };
    *reported
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

fn machine_key_path() -> Result<PathBuf, String> {
    let base = if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        PathBuf::from(xdg)
    } else if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".local/share")
    } else {
        return Err("cannot locate machine key: neither XDG_DATA_HOME nor HOME is set".to_string());
    };
    Ok(base.join("rosec").join("machine-key"))
}

struct TemporaryEntry<'a> {
    directory: &'a File,
    name: CString,
    published: bool,
}

impl Drop for TemporaryEntry<'_> {
    fn drop(&mut self) {
        if !self.published {
            unsafe {
                libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0);
            }
        }
    }
}

fn open_private_directory(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotADirectory {
                format!(
                    "machine key directory {} is not a real directory",
                    path.display()
                )
            } else {
                format!(
                    "failed to open machine key directory {}: {error}",
                    path.display()
                )
            }
        })?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?;
    if !metadata.is_dir() {
        return Err(format!(
            "machine key directory {} is not a real directory",
            path.display()
        ));
    }
    let uid = unsafe { libc::geteuid() };
    if metadata.uid() != uid {
        return Err(format!(
            "machine key directory {} is owned by uid {} (expected {})",
            path.display(),
            metadata.uid(),
            uid
        ));
    }
    if metadata.mode() & 0o777 != 0o700 && unsafe { libc::fchmod(file.as_raw_fd(), 0o700) } != 0 {
        return Err(format!(
            "cannot restrict {} permissions: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(file)
}

/// Atomically publish a complete key without replacing another creator's key.
fn write_secret(directory: &File, path: &Path, data: &[u8]) -> Result<bool, String> {
    static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let (mut file, temp_name) = (0..100)
        .find_map(|_| {
            let nonce = NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let name = format!(".machine-key-{}-{nonce}", std::process::id());
            let ctemp = match CString::new(name) {
                Ok(name) => name,
                Err(error) => {
                    return Some(Err(format!("invalid temporary machine key name: {error}")));
                }
            };
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    ctemp.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            (fd >= 0).then(|| Ok((unsafe { File::from_raw_fd(fd) }, ctemp)))
        })
        .transpose()?
        .ok_or_else(|| {
            format!(
                "cannot create temporary machine key in {}: {}",
                path.parent().unwrap_or(Path::new(".")).display(),
                std::io::Error::last_os_error()
            )
        })?;
    let mut temporary = TemporaryEntry {
        directory,
        name: temp_name.clone(),
        published: false,
    };
    file.write_all(data).map_err(|error| {
        format!(
            "cannot write temporary machine key in {}: {error}",
            path.parent().unwrap_or(Path::new(".")).display()
        )
    })?;
    file.sync_all().map_err(|error| {
        format!(
            "cannot persist temporary machine key in {}: {error}",
            path.parent().unwrap_or(Path::new(".")).display()
        )
    })?;
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            directory.as_raw_fd(),
            temp_name.as_ptr(),
            directory.as_raw_fd(),
            c"machine-key".as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        temporary.published = true;
        Ok(true)
    } else {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            Ok(false)
        } else if matches!(
            error.raw_os_error(),
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
        ) {
            Err(format!(
                "cannot publish machine key at {}: creating a machine key requires Linux and filesystem support for renameat2(RENAME_NOREPLACE): {error}",
                path.display()
            ))
        } else {
            Err(format!(
                "cannot publish machine key at {}: {error}",
                path.display()
            ))
        }
    }
}

fn ensure_private_directory(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("failed to create {}: {e}", path.display()))
}

fn read_existing(directory: &File, _path: &Path) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c"machine-key".as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "machine key is not a regular file",
        ));
    }
    let effective_uid = unsafe { libc::geteuid() };
    if metadata.uid() != effective_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "machine key is owned by uid {} (expected {})",
                metadata.uid(),
                effective_uid,
            ),
        ));
    }
    if metadata.nlink() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "machine key has hard-link count {} (expected 1)",
                metadata.nlink()
            ),
        ));
    }
    if metadata.mode() & 0o777 != 0o600 && unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut buffer = Zeroizing::new([0u8; 33]);
    let mut count = 0;
    while count < buffer.len() {
        let read = file.read(&mut buffer[count..])?;
        if read == 0 {
            break;
        }
        count += read;
    }
    Ok(Zeroizing::new(buffer[..count].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn with_tmp_home(f: impl FnOnce()) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = std::env::temp_dir().join(format!("rosec-machinekey-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let _guard = crate::TEST_ENV_MUTEX.lock().unwrap();
        unsafe { std::env::set_var("XDG_DATA_HOME", &tmp) };
        f();
        unsafe { std::env::remove_var("XDG_DATA_HOME") };
        drop(_guard);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sidecar_queries_are_lazy_fail_closed_and_retry_on_the_next_scan() {
        with_tmp_home(|| {
            use crate::{Attributes, ItemMeta, metadata_matcher, sidecar_attribute_hash};
            let path = machine_key_path().unwrap();
            let query =
                Attributes::from([("app".into(), "one".into()), ("tag".into(), "two".into())]);
            let mut item = ItemMeta {
                id: "1".into(),
                provider_id: "vault".into(),
                label: "test".into(),
                attributes: query.clone(),
                created: None,
                modified: None,
                locked: false,
                attribute_hashes: None,
            };
            let matches = metadata_matcher(&query);
            assert!(matches(&item));
            assert!(!path.exists());
            item.attribute_hashes = Some(Attributes::new());
            assert!(metadata_matcher(&Attributes::new())(&item));
            assert!(!path.exists());

            let hashes = query
                .iter()
                .map(|(k, v)| (k.clone(), sidecar_attribute_hash(v).unwrap()))
                .collect();
            item.attribute_hashes = Some(hashes);
            assert!(matches(&item));
            let key = load_or_create().unwrap();
            std::fs::write(&path, b"bad key").unwrap();
            assert!(matches(&item));
            assert!(!metadata_matcher(&query)(&item));
            std::fs::write(path, key.as_slice()).unwrap();
            assert!(metadata_matcher(&query)(&item));
            item.attribute_hashes.as_mut().unwrap().remove("app");
            assert!(!matches(&item));
        });
    }

    #[test]
    fn concurrent_first_use_keeps_one_installation_key() {
        with_tmp_home(|| {
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let tasks: Vec<_> = (0..8)
                .map(|_| {
                    let barrier = std::sync::Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        load_or_create().unwrap()
                    })
                })
                .collect();
            let keys: Vec<_> = tasks.into_iter().map(|t| t.join().unwrap()).collect();
            assert!(keys.iter().all(|key| **key == *keys[0]));
            assert_eq!(*load_or_create().unwrap(), *keys[0]);
        });
    }

    #[test]
    fn generates_32_bytes() {
        with_tmp_home(|| {
            let key = load_or_create().unwrap();
            assert_eq!(key.len(), 32);
        });
    }

    #[test]
    fn newly_published_key_is_readable_without_a_hard_link_fallback() {
        with_tmp_home(|| {
            let key = load_or_create().unwrap();
            let path = machine_key_path().unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 1);
            assert_eq!(*load_or_create().unwrap(), *key);
        });
    }

    #[test]
    fn existing_key_is_restricted_before_it_is_read() {
        with_tmp_home(|| {
            let path = machine_key_path().unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::set_permissions(
                path.parent().unwrap(),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            std::fs::write(&path, [11u8; 32]).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

            assert_eq!(*load_or_create().unwrap(), [11u8; 32]);
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            assert_eq!(
                std::fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
                0o700
            );
        });
    }

    #[test]
    fn symlinked_machine_key_is_rejected_without_changing_target_and_recovers() {
        with_tmp_home(|| {
            let path = machine_key_path().unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let target = path.parent().unwrap().join("other-file");
            let original = [19u8; 32];
            std::fs::write(&target, original).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();

            let error = load_or_create().unwrap_err();
            assert!(error.contains(&path.display().to_string()), "{error}");
            assert!(error.contains("symbolic link"), "{error}");
            assert_eq!(std::fs::read(&target).unwrap(), original);

            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, original).unwrap();
            assert_eq!(*load_or_create().unwrap(), original);
        });
    }

    #[test]
    fn hard_linked_machine_key_is_rejected_without_mutation_and_recovers() {
        with_tmp_home(|| {
            let path = machine_key_path().unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let original = [23u8; 32];
            std::fs::write(&path, original).unwrap();
            let extra_link = path.parent().unwrap().join("second-link");
            std::fs::hard_link(&path, &extra_link).unwrap();

            let error = load_or_create().unwrap_err();
            assert!(error.contains(&path.display().to_string()), "{error}");
            assert!(error.contains("hard-link count 2"), "{error}");
            assert_eq!(std::fs::read(&path).unwrap(), original);
            assert_eq!(std::fs::read(&extra_link).unwrap(), original);

            std::fs::remove_file(extra_link).unwrap();
            assert_eq!(*load_or_create().unwrap(), original);
        });
    }

    #[test]
    fn symlinked_rosec_directory_is_rejected_without_mutation_and_recovers() {
        with_tmp_home(|| {
            let path = machine_key_path().unwrap();
            let data_home = path.parent().unwrap().parent().unwrap();
            let target_dir = data_home.join("real-rosec");
            std::fs::create_dir(&target_dir).unwrap();
            let original = [29u8; 32];
            std::fs::write(target_dir.join("machine-key"), original).unwrap();
            std::os::unix::fs::symlink(&target_dir, path.parent().unwrap()).unwrap();

            let error = load_or_create().unwrap_err();
            assert!(
                error.contains(&path.parent().unwrap().display().to_string()),
                "{error}"
            );
            assert!(error.contains("not a real directory"), "{error}");
            assert_eq!(
                std::fs::read(target_dir.join("machine-key")).unwrap(),
                original
            );

            std::fs::remove_file(path.parent().unwrap()).unwrap();
            std::fs::create_dir(path.parent().unwrap()).unwrap();
            std::fs::write(&path, original).unwrap();
            assert_eq!(*load_or_create().unwrap(), original);
        });
    }

    #[test]
    fn incorrectly_sized_machine_key_is_preserved_and_can_be_repaired() {
        with_tmp_home(|| {
            let path = machine_key_path().unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            for size in [31usize, 33] {
                let original = vec![size as u8; size];
                std::fs::write(&path, &original).unwrap();

                let error = load_or_create().unwrap_err();
                assert!(error.contains(&path.display().to_string()), "{error}");
                assert!(error.contains(&format!("length {size}")), "{error}");
                assert_eq!(std::fs::read(&path).unwrap(), original);

                let repaired = [size as u8; 32];
                std::fs::write(&path, repaired).unwrap();
                assert_eq!(*load_or_create().unwrap(), repaired);
                std::fs::remove_file(&path).unwrap();
            }
        });
    }

    #[test]
    fn stable_across_calls() {
        with_tmp_home(|| {
            let k1 = load_or_create().unwrap();
            let k2 = load_or_create().unwrap();
            assert_eq!(k1.as_slice(), k2.as_slice());
        });
    }

    #[test]
    fn different_installs_get_different_keys() {
        with_tmp_home(|| {
            let k1 = load_or_create().unwrap();
            // Remove the file to simulate a new install.
            std::fs::remove_file(machine_key_path().unwrap()).unwrap();
            let k2 = load_or_create().unwrap();
            assert_ne!(k1.as_slice(), k2.as_slice());
        });
    }
}
