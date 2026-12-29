//! Host-side file access for WASM guests.
//!
//! Some providers (notably `keepassxc-file`) need to read a single
//! user-configured file — the encrypted database.  WASI's pre-open mechanism
//! is directory-scoped, which would expose every sibling file in that
//! directory to the guest.  This module provides per-file scoping instead:
//!
//! - The host pre-canonicalises the configured paths.
//! - At request time, the host canonicalises the requested path and rejects
//!   anything not in the exact allow-list.
//! - Symlinks and `..` traversal can't escape because both sides go through
//!   `std::fs::canonicalize`.
//!
//! Two host functions are exposed (registered in `extism:host/user`, not the
//! `env` namespace, so they don't shadow built-ins):
//!
//! | Function     | Input (offset → string) | Output (offset → bytes) |
//! |--------------|-------------------------|-------------------------|
//! | `file_read`  | UTF-8 path              | raw file contents       |
//! | `file_stat`  | UTF-8 path              | JSON file metadata     |

use std::fs::File;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::host_state::HostBindings;
use extism::{CurrentPlugin, Function, Val, ValType};
use serde::Serialize;

use crate::path_util::expand_tilde;

/// Namespace where the guest-side `#[host_fn] extern "ExtismHost"` import
/// declarations are looked up.  Matches the default used by `extism-pdk`
/// when no explicit namespace is given on the `extern` block.
pub(crate) const HOST_USER_MODULE: &str = "extism:host/user";

/// State shared by `file_read` and `file_stat` — the canonicalised allow-list.
///
/// `allowed` holds canonicalised paths.  Paths that fail canonicalisation
/// (e.g. the file doesn't exist yet at host startup) fall through to the
/// raw path as a best-effort match — `file_read` will still re-canonicalise
/// at call time.
#[derive(Clone)]
pub(crate) struct FileState {
    pub(crate) allowed: Vec<PathBuf>,
    revisions: RandomState,
    opener: Option<crossbeam_channel::Sender<OpenRequest>>,
}

struct OpenRequest {
    index: usize,
    reply: crossbeam_channel::Sender<io::Result<File>>,
}

impl FileState {
    /// Landlock binds the worker to individual inodes. A save can replace
    /// one, so let a host thread open the exact configured files by index.
    /// The worker never needs directory-wide read rights.
    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_opener(&mut self) -> io::Result<()> {
        use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
        if self.allowed.is_empty() {
            return Ok(());
        }
        let paths = self.allowed.clone();
        let (tx, requests) = crossbeam_channel::bounded::<OpenRequest>(1);
        std::thread::Builder::new()
            .name("rosec-file-open".into())
            .spawn(move || {
                // The allow-list is immutable. Never accept a guest-supplied path,
                // open flags, or a symlink in any component of a replacement.
                for request in requests {
                    let result = paths
                        .get(request.index)
                        .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))
                        .and_then(|path| {
                            let fd = openat2(
                                CWD,
                                path,
                                OFlags::RDONLY
                                    | OFlags::CLOEXEC
                                    | OFlags::NONBLOCK
                                    | OFlags::NOCTTY,
                                Mode::empty(),
                                ResolveFlags::NO_SYMLINKS,
                            )?;
                            Ok(File::from(fd))
                        });
                    let _ = request.reply.send(result);
                }
            })?;
        self.opener = Some(tx);
        Ok(())
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let index = self
            .allowed
            .iter()
            .position(|allowed| allowed == path)
            .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
        if let Some(opener) = &self.opener {
            let (reply, response) = crossbeam_channel::bounded(1);
            let closed = || io::Error::from(io::ErrorKind::BrokenPipe);
            opener
                .send(OpenRequest { index, reply })
                .map_err(|_| closed())?;
            match response.recv().map_err(|_| closed())? {
                // Older kernels have neither openat2 nor Landlock.
                Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => {}
                result => {
                    return crate::bounded_file::read_open_file(result?, MAX_PROVIDER_FILE_BYTES);
                }
            }
        }
        crate::bounded_file::read(path, MAX_PROVIDER_FILE_BYTES)
    }
}

pub(crate) fn new_file_state(allowed_files: &[PathBuf]) -> FileState {
    let allowed = allowed_files
        .iter()
        .map(|p| {
            let expanded = expand_tilde(p);
            std::fs::canonicalize(&expanded).unwrap_or(expanded)
        })
        .collect();

    FileState {
        allowed,
        revisions: RandomState::new(),
        opener: None,
    }
}

pub(crate) fn bind_file_host_functions(bindings: &HostBindings) -> Vec<Function> {
    vec![
        bindings.bind(
            HOST_USER_MODULE,
            "file_read",
            [ValType::I64],
            [ValType::I64],
            |state| &mut state.file,
            file_read_impl,
        ),
        bindings.bind(
            HOST_USER_MODULE,
            "file_stat",
            [ValType::I64],
            [ValType::I64],
            |state| &mut state.file,
            file_stat_impl,
        ),
    ]
}

/// Reads the string and frees the WASM memory handle (caller must not double-free).
fn read_path_arg(data: &mut CurrentPlugin, offset: u64) -> Result<String, extism::Error> {
    let handle = data
        .memory_handle(offset)
        .ok_or_else(|| extism::Error::msg(format!("invalid memory offset: {offset}")))?;
    let bytes = data.memory_bytes(handle)?.to_vec();
    data.memory_free(handle)?;
    String::from_utf8(bytes).map_err(|e| extism::Error::msg(format!("path is not UTF-8: {e}")))
}

fn write_output_bytes(data: &mut CurrentPlugin, bytes: &[u8]) -> Result<u64, extism::Error> {
    let handle = data.memory_new(bytes)?;
    Ok(handle.offset())
}

/// Validate a path against the allow-list.  Expands a leading `~/` against
/// `$HOME`, then canonicalises so symlinks and `..` traversal can't escape.
fn check_allowed(state: &FileState, path: &Path) -> Result<PathBuf, extism::Error> {
    let expanded = expand_tilde(path);
    let canon = std::fs::canonicalize(&expanded).map_err(|e| {
        extism::Error::msg(format!(
            "file_read: cannot canonicalise '{}': {e}",
            path.display()
        ))
    })?;
    if !state.allowed.contains(&canon) {
        return Err(extism::Error::msg(format!(
            "file_read: '{}' is not in the allow-list",
            path.display()
        )));
    }
    Ok(canon)
}

const MAX_PROVIDER_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// `file_read(path: string) -> bytes`
fn file_read_impl(
    data: &mut CurrentPlugin,
    input: &[Val],
    output: &mut [Val],
    state: &mut FileState,
) -> Result<(), extism::Error> {
    let path_offset = input[0].unwrap_i64() as u64;
    let raw_path = read_path_arg(data, path_offset)?;

    let canon = check_allowed(state, Path::new(&raw_path))?;

    let bytes = state
        .read(&canon)
        .map_err(|e| extism::Error::msg(format!("file_read: '{}': {e}", canon.display())))?;

    let out = write_output_bytes(data, &bytes)?;
    output[0] = Val::I64(out as i64);
    Ok(())
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct StatResponse {
    /// Modification time, seconds since UNIX epoch.  0 if unavailable.
    mtime_secs: u64,
    size: u64,
    revision: u64,
}

impl FileState {
    fn stat(&self, meta: &std::fs::Metadata) -> StatResponse {
        // Detect same-second edits and atomic replacements even when mtime
        // is preserved. Keep device, inode and ctime private to the host.
        let revision = self.revisions.hash_one((
            meta.dev(),
            meta.ino(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        ));
        StatResponse {
            mtime_secs: meta.mtime().try_into().unwrap_or_default(),
            size: meta.len(),
            revision,
        }
    }
}

/// `file_stat(path: string) -> json` — metadata for the requested file.
fn file_stat_impl(
    data: &mut CurrentPlugin,
    input: &[Val],
    output: &mut [Val],
    state: &mut FileState,
) -> Result<(), extism::Error> {
    let path_offset = input[0].unwrap_i64() as u64;
    let raw_path = read_path_arg(data, path_offset)?;

    let canon = check_allowed(state, Path::new(&raw_path))?;

    let meta = std::fs::metadata(&canon)
        .map_err(|e| extism::Error::msg(format!("file_stat: '{}': {e}", canon.display())))?;

    let response = state.stat(&meta);
    let json = serde_json::to_vec(&response)
        .map_err(|e| extism::Error::msg(format!("file_stat: serialize: {e}")))?;

    let out = write_output_bytes(data, &json)?;
    output[0] = Val::I64(out as i64);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[cfg(target_os = "linux")]
    #[test]
    fn opener_accepts_replacements_but_rejects_siblings_and_redirects() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().canonicalize().unwrap();
        let path = parent.join("allowed");
        let other = parent.join("unrelated");
        std::fs::write(&path, "first").unwrap();
        std::fs::write(&other, "other").unwrap();
        let mut files = new_file_state(std::slice::from_ref(&path));
        files.prepare_opener().unwrap();
        assert_eq!(files.read(&path).unwrap(), b"first");
        assert!(files.read(&other).is_err());
        let next = parent.join("save");
        std::fs::write(&next, "second").unwrap();
        std::fs::rename(&next, &path).unwrap();
        assert_eq!(files.read(&path).unwrap(), b"second");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(check_allowed(&files, &path).is_err());
        assert!(files.read(&path).is_err());
    }

    #[test]
    fn stat_distinguishes_same_second_edits_and_timestamp_preserving_replacements() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("database");
        let original = std::fs::File::create(&path).unwrap();
        let stamp = UNIX_EPOCH + Duration::from_secs(100);
        original.set_modified(stamp).unwrap();
        let state = new_file_state(std::slice::from_ref(&path));
        let stat = || state.stat(&std::fs::metadata(&path).unwrap());
        let first = stat();
        assert_eq!(first, stat());
        original
            .set_modified(stamp + Duration::from_millis(500))
            .unwrap();
        let edited = stat();
        assert_eq!(first.mtime_secs, edited.mtime_secs);
        assert_ne!(first.revision, edited.revision);
        let replacement = dir.path().join("new");
        std::fs::File::create(&replacement)
            .unwrap()
            .set_modified(stamp)
            .unwrap();
        std::fs::rename(replacement, path.as_path()).unwrap();
        let replaced = stat();
        assert_eq!(first.size, replaced.size);
        assert_eq!(first.mtime_secs, replaced.mtime_secs);
        assert_ne!(first.revision, replaced.revision);
        let json = serde_json::to_value(replaced).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 3);
        assert!(json.get("revision").is_some());
    }
}
