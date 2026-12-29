//! Shared read-only synthetic-tree machinery for the FUSE filesystems.
//!
//! Both the SSH and TOTP filesystems expose a small static directory tree of
//! generated files, backed by an in-memory snapshot swapped under an `RwLock`.
//! The per-inode layout and file content differ (stored bytes vs freshly
//! generated TOTP codes), but the FUSE plumbing — attribute lookups, directory
//! listing, and the read-only operation handlers — is identical.
//!
//! This module holds that shared half: implement [`SynthSnapshot`] for a
//! snapshot type, then have its `Filesystem` methods delegate to the free
//! functions here (`lookup`, `getattr`, `read`, `readdir`, …).

use std::ffi::OsStr;
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    Errno, FileAttr, FileHandle, FileType, FopenFlags, Generation, INodeNo, ReplyAttr, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
};

/// Attribute/entry cache lifetime handed back to the kernel.
///
/// Zero prevents the kernel from serving stale dentries or attributes across
/// snapshot rebuilds, locks, or revocations.
const TTL: Duration = Duration::ZERO;

/// Build a read-only [`FileAttr`] for a synthetic inode (dirs `0o500`, files
/// `0o400`, owned by the mounting user).
pub fn make_attr(
    ino: INodeNo,
    kind: FileType,
    size: u64,
    nlink: u32,
    mtime: SystemTime,
) -> FileAttr {
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    FileAttr {
        ino,
        size,
        blocks: size.div_ceil(512),
        atime: mtime,
        mtime,
        ctime: mtime,
        crtime: UNIX_EPOCH,
        kind,
        perm: if kind == FileType::Directory {
            0o500
        } else {
            0o400
        },
        nlink,
        uid,
        gid,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

/// A snapshot of a read-only synthetic tree — enough for the shared FUSE
/// handlers to answer lookups, listings, and reads. The concrete snapshot owns
/// the per-inode layout and the content source.
pub trait SynthSnapshot: Send + Sync {
    /// Attributes for an inode, or `None` if it does not exist.
    fn file_attr(&self, ino: u64) -> Option<FileAttr>;
    /// Children of a directory inode: `(name, child_ino, is_dir)`.
    fn dir_children(&self, ino: u64) -> Option<&[(String, u64, bool)]>;
    /// Whether an inode is one of the tree's directories.
    fn is_dir(&self, ino: u64) -> bool;
    /// The parent of an inode (the root is its own parent).
    fn parent_ino(&self, ino: u64) -> u64;
    /// Number of files, for `statfs`.
    fn file_count(&self) -> u64;

    /// Resolve a name within a directory to its inode.
    fn lookup_in_dir(&self, parent: u64, name: &str) -> Option<u64> {
        self.dir_children(parent)?
            .iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, ino, _)| *ino)
    }
}

/// Take the snapshot read lock, replying `EIO` on poisoning.
macro_rules! snapshot {
    ($lock:expr, $reply:expr) => {
        match $lock.read() {
            Ok(guard) => guard,
            Err(_) => {
                $reply.error(Errno::EIO);
                return;
            }
        }
    };
}

pub fn lookup<S: SynthSnapshot>(
    lock: &RwLock<S>,
    parent: INodeNo,
    name: &OsStr,
    reply: ReplyEntry,
) {
    let Some(name_str) = name.to_str() else {
        reply.error(Errno::ENOENT);
        return;
    };
    let snap = snapshot!(lock, reply);
    match snap
        .lookup_in_dir(parent.0, name_str)
        .and_then(|ino| snap.file_attr(ino))
    {
        Some(attr) => reply.entry(&TTL, &attr, Generation(0)),
        None => reply.error(Errno::ENOENT),
    }
}

pub fn getattr<S: SynthSnapshot>(lock: &RwLock<S>, ino: INodeNo, reply: ReplyAttr) {
    let snap = snapshot!(lock, reply);
    match snap.file_attr(ino.0) {
        Some(attr) => reply.attr(&TTL, &attr),
        None => reply.error(Errno::ENOENT),
    }
}

pub fn access<S: SynthSnapshot>(lock: &RwLock<S>, ino: INodeNo, reply: ReplyEmpty) {
    let snap = snapshot!(lock, reply);
    match snap.file_attr(ino.0) {
        Some(_) => reply.ok(),
        None => reply.error(Errno::ENOENT),
    }
}

/// Return the `[offset, offset + size)` subslice of `bytes`.
pub fn slice_bytes(bytes: &[u8], offset: u64, size: u32) -> &[u8] {
    let start = usize::try_from(offset)
        .unwrap_or(bytes.len())
        .min(bytes.len());
    let end = start.saturating_add(size as usize).min(bytes.len());
    &bytes[start..end]
}

/// Reply to `open` with a per-open handle and direct I/O enabled so the kernel
/// never caches stale file data or truncates reads against a stale `i_size`.
pub fn open_direct(fh: u64, reply: ReplyOpen) {
    reply.opened(FileHandle(fh), FopenFlags::FOPEN_DIRECT_IO);
}

pub fn opendir<S: SynthSnapshot>(lock: &RwLock<S>, ino: INodeNo, reply: ReplyOpen) {
    let snap = snapshot!(lock, reply);
    if snap.is_dir(ino.0) {
        reply.opened(FileHandle(0), FopenFlags::empty());
    } else {
        reply.error(Errno::ENOENT);
    }
}

pub fn read_slice(bytes: &[u8], offset: u64, size: u32, reply: ReplyData) {
    reply.data(slice_bytes(bytes, offset, size));
}

pub fn readdir<S: SynthSnapshot>(
    lock: &RwLock<S>,
    ino: INodeNo,
    offset: u64,
    mut reply: ReplyDirectory,
) {
    let snap = snapshot!(lock, reply);
    if !snap.is_dir(ino.0) {
        reply.error(Errno::ENOENT);
        return;
    }

    let children = snap.dir_children(ino.0).unwrap_or_default();
    for (child, next, kind, name) in
        directory_entries(ino.0, snap.parent_ino(ino.0), children, offset)
    {
        if reply.add(INodeNo(child), next, kind, name) {
            break;
        }
    }
    reply.ok();
}

/// Offsets count accepted entries, including the two synthetic directory links.
/// Borrow names directly from the snapshot until the reply buffer fills.
fn directory_entries(
    ino: u64,
    parent: u64,
    children: &[(String, u64, bool)],
    offset: u64,
) -> impl Iterator<Item = (u64, u64, FileType, &str)> {
    let offset = usize::try_from(offset).unwrap_or(usize::MAX);
    let links = [
        (ino, 1, FileType::Directory, "."),
        (parent, 2, FileType::Directory, ".."),
    ];
    let children = children
        .iter()
        .enumerate()
        .skip(offset.saturating_sub(2))
        .map(|(i, (name, child, is_dir))| {
            let kind = if *is_dir {
                FileType::Directory
            } else {
                FileType::RegularFile
            };
            (*child, i as u64 + 3, kind, name.as_str())
        });
    links.into_iter().skip(offset).chain(children)
}

pub fn statfs<S: SynthSnapshot>(lock: &RwLock<S>, reply: ReplyStatfs) {
    let snap = snapshot!(lock, reply);
    reply.statfs(0, 0, 0, snap.file_count(), 0, 4096, 255, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readdir_resumes_at_each_cookie_and_borrows_names() {
        let children = [("keys".to_owned(), 8, true), ("code".to_owned(), 9, false)];
        let expected = [
            (7, 1, FileType::Directory, "."),
            (1, 2, FileType::Directory, ".."),
            (8, 3, FileType::Directory, "keys"),
            (9, 4, FileType::RegularFile, "code"),
        ];
        for start in 0..=expected.len() {
            let page = directory_entries(7, 1, &children, start as u64);
            assert!(page.eq(expected[start..].iter().copied()));
        }
        assert!(
            directory_entries(7, 1, &children, u64::MAX)
                .next()
                .is_none()
        );
        assert!(directory_entries(7, 1, &[], 0).eq(expected[..2].iter().copied()));
        let name = directory_entries(7, 1, &children, 2).next().unwrap().3;
        assert!(std::ptr::eq(name, children[0].0.as_str()));
    }
}
