//! Publish a detach atomically and validate the file actually displaced by the rename.
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use sha2::{Digest, Sha256};

fn pending(path: &Path) -> PathBuf {
    path.with_added_extension("rosec-detach")
}

pub(super) fn fingerprint(file: &File, bytes: &[u8]) -> Result<[u8; 32]> {
    hash_document(file, bytes, Sha256::new())
}

fn hash_document(file: &File, bytes: &[u8], mut hash: Sha256) -> Result<[u8; 32]> {
    let meta = file.metadata()?;
    hash.update(meta.mode().to_le_bytes());
    hash.update(meta.uid().to_le_bytes());
    hash.update(meta.gid().to_le_bytes());
    #[cfg(target_os = "linux")]
    if let Some(acl) = super::access_acl(file)? {
        hash.update(acl);
    }
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
    Ok(hash.finalize().into())
}

fn matches(path: &Path, digest: &[u8]) -> Result<bool> {
    let file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e)
            if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied)
                || e.raw_os_error() == Some(libc::ELOOP) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.is_file() {
        return Ok(false);
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    (&file)
        .take(crate::config_load::MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > crate::config_load::MAX_FILE_BYTES {
        return Ok(false);
    }
    if fingerprint(&file, &bytes)? == digest {
        return Ok(true);
    }
    // Earlier receipts also hashed the original device and inode.
    let meta = file.metadata()?;
    let mut legacy = Sha256::new();
    legacy.update(meta.dev().to_le_bytes());
    legacy.update(meta.ino().to_le_bytes());
    Ok(hash_document(&file, &bytes, legacy)? == digest)
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn restore_link(source: &Path, path: &Path) -> Result<()> {
    match fs::hard_link(source, path) {
        Ok(()) => File::open(path.parent().context("missing config directory")?)?.sync_all()?,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn restore_claim(claim: &Path, path: &Path) -> Result<()> {
    match renameat_with(CWD, claim, CWD, path, RenameFlags::NOREPLACE) {
        Ok(()) => {
            File::open(claim.parent().context("missing detach journal")?)?.sync_all()?;
            File::open(path.parent().context("missing config directory")?)?.sync_all()?;
        }
        Err(rustix::io::Errno::EXIST) => (),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(super) fn needs_recovery(path: &Path) -> Result<bool> {
    exists(&pending(path))
}

// The caller holds the config lock. A claim exists only while restoring a
// conflicting document. Linking it back never overwrites a later external save.
pub(super) fn recover(path: &Path) -> Result<bool> {
    let journal = pending(path);
    if !exists(&journal)? {
        return Ok(true);
    }
    let meta = fs::symlink_metadata(&journal)?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::geteuid() },
        "unexpected detach directory {}",
        journal.display()
    );
    let receipt = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(journal.join("digests"))?;
    ensure!(receipt.metadata()?.is_file(), "invalid detach receipt");
    let mut hashes = Vec::new();
    receipt.take(65).read_to_end(&mut hashes)?;
    ensure!(
        hashes.len() == 64,
        "invalid pending detach in {}",
        journal.display()
    );
    let (before, after) = hashes.split_at(32);
    let swap = journal.join("swap");
    let claim = journal.join("claimed");
    let parent = path.parent().context("missing config directory")?;
    let conflict = !matches(&swap, before)? && !matches(&swap, after)?;
    if conflict {
        let displaced = fs::symlink_metadata(&swap).with_context(|| {
            format!(
                "cannot recover the displaced config from {}",
                journal.display()
            )
        })?;
        let restorable = if displaced.is_symlink() {
            parent.join(fs::read_link(&swap)?).is_file()
        } else {
            displaced.is_file()
        };
        ensure!(
            restorable,
            "displaced config in {} is not a regular file or a link to one",
            journal.display()
        );
        let mut claimed_live = false;
        if !exists(&claim)? && matches(path, after)? {
            match renameat_with(CWD, path, CWD, &claim, RenameFlags::NOREPLACE) {
                Ok(()) => {
                    claimed_live = true;
                    File::open(&journal)?.sync_all()?;
                    File::open(parent)?.sync_all()?;
                }
                Err(rustix::io::Errno::NOENT) => (),
                Err(e) => return Err(e.into()),
            }
        }
        // Restored legacy receipts or changed metadata can make both versions
        // unrecognizable. Keep the journal intact for explicit recovery.
        let valid_claim = matches(&claim, after);
        if claimed_live && !matches!(valid_claim, Ok(true)) {
            restore_claim(&claim, path)?;
        }
        ensure!(
            valid_claim?,
            "cannot identify the staged config; preserve {} and {} for recovery",
            path.display(),
            journal.display()
        );
        if let Err(error) = restore_link(&swap, path) {
            restore_claim(&claim, path)?;
            return Err(error).with_context(|| {
                format!(
                    "cannot restore the displaced config from {}",
                    journal.display()
                )
            });
        }
    }
    File::open(parent)?.sync_all()?;
    // A racing editor could even have replaced the config with a directory.
    // Leave unexpected objects for inspection instead of recursively deleting them.
    for entry in fs::read_dir(&journal)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        ensure!(
            (ty.is_file() || ty.is_symlink())
                && ["digests", "swap", "claimed"]
                    .iter()
                    .any(|s| entry.file_name() == *s),
            "unexpected file in {}",
            journal.display()
        );
    }
    ensure!(
        path.is_file(),
        "no live config file at {}; recover the saved document from {}",
        path.display(),
        journal.display()
    );
    let retired = tempfile::tempdir_in(parent)?;
    fs::rename(&journal, retired.path())?;
    File::open(parent)?.sync_all()?;
    Ok(!conflict)
}

pub(super) fn publish(
    path: &Path,
    before: [u8; 32],
    updated: &str,
    tmp: tempfile::NamedTempFile,
) -> Result<()> {
    let parent = path.parent().context("missing config directory")?;
    let staging = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let hashes = [before, fingerprint(tmp.as_file(), updated.as_bytes())?].concat();
    tmp.persist(staging.path().join("swap"))?;
    let receipt = staging.path().join("digests");
    fs::write(&receipt, hashes)?;
    File::open(receipt)?.sync_all()?;
    File::open(staging.path())?.sync_all()?;
    let journal = pending(path);
    renameat_with(CWD, staging.path(), CWD, &journal, RenameFlags::NOREPLACE)?;
    File::open(parent)?.sync_all()?;
    renameat_with(CWD, journal.join("swap"), CWD, path, RenameFlags::EXCHANGE)?;
    File::open(&journal)?.sync_all()?;
    File::open(parent)?.sync_all()?;
    ensure!(recover(path)?, "configuration changed during detach; retry");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_permission_change_preserves_the_original_document() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "original").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let before = fingerprint(&File::open(&path).unwrap(), b"original").unwrap();
        let proposal = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        fs::write(proposal.path(), "edited").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(publish(&path, before, "edited", proposal).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "original");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn missing_root_preserves_the_recognized_journal_document() {
        for original in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            let journal = pending(&path);
            fs::create_dir(&journal).unwrap();
            fs::set_permissions(&journal, fs::Permissions::from_mode(0o700)).unwrap();
            let swap = journal.join("swap");
            fs::write(&swap, "surviving document").unwrap();
            let digest = fingerprint(&File::open(&swap).unwrap(), b"surviving document").unwrap();
            let pair = if original {
                [digest, [0; 32]]
            } else {
                [[0; 32], digest]
            };
            fs::write(journal.join("digests"), pair.concat()).unwrap();

            for _ in 0..2 {
                let error = crate::config_load::load(&path).unwrap_err();
                assert!(error.to_string().contains(&journal.display().to_string()));
                assert_eq!(fs::read(&swap).unwrap(), b"surviving document");
                assert!(!path.exists());
            }
        }
    }

    #[test]
    fn missing_swap_preserves_the_live_document_on_repeated_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let journal = pending(&path);
        fs::create_dir(&journal).unwrap();
        fs::set_permissions(&journal, fs::Permissions::from_mode(0o700)).unwrap();
        let document = b"# current config";
        fs::write(&path, document).unwrap();
        let after = fingerprint(&File::open(&path).unwrap(), document).unwrap();
        fs::write(journal.join("digests"), [[0; 32], after].concat()).unwrap();

        for _ in 0..2 {
            let error = crate::config_load::load(&path).unwrap_err();
            assert!(error.to_string().contains(&journal.display().to_string()));
            assert_eq!(fs::read(&path).unwrap(), document);
            assert!(!journal.join("claimed").exists());
        }
    }

    #[test]
    fn unrecognized_restored_documents_remain_available_for_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let journal = pending(&path);
        fs::create_dir(&journal).unwrap();
        fs::set_permissions(&journal, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(journal.join("digests"), [0; 64]).unwrap();
        fs::write(journal.join("claimed"), "first").unwrap();
        fs::write(journal.join("swap"), "second").unwrap();
        assert!(recover(&path).is_err());
        assert_eq!(fs::read(journal.join("claimed")).unwrap(), b"first");
        assert_eq!(fs::read(journal.join("swap")).unwrap(), b"second");
        assert!(!path.exists());
    }

    #[test]
    fn concurrent_save_wins_at_publication_and_after_interrupted_exchange() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "original").unwrap();
        let before = fingerprint(&File::open(&path).unwrap(), b"original").unwrap();
        fs::write(&path, "external").unwrap();
        let proposal = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        fs::write(proposal.path(), "edited").unwrap();
        assert!(publish(&path, before, "edited", proposal).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "external");
        for saved_again in [false, true] {
            let j = pending(&path);
            fs::create_dir(&j).unwrap();
            fs::set_permissions(&j, fs::Permissions::from_mode(0o700)).unwrap();
            fs::write(&path, "edited").unwrap();
            let hashes = [
                before,
                fingerprint(&File::open(&path).unwrap(), b"edited").unwrap(),
            ]
            .concat();
            fs::write(j.join("digests"), hashes).unwrap();
            fs::write(j.join("swap"), "external").unwrap();
            // File-level restore gives the claimed proposal a different inode.
            fs::copy(&path, j.join("claimed")).unwrap();
            fs::remove_file(&path).unwrap();
            if saved_again {
                fs::write(&path, "later").unwrap();
            }
            super::super::recover_detach(&path).unwrap();
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                if saved_again { "later" } else { "external" }
            );
        }
    }
}
