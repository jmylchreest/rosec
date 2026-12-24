//! FUSE virtual filesystem for TOTP codes.
//!
//! Mounts at `$XDG_RUNTIME_DIR/rosec/totp/` and exposes:
//!
//! ```text
//! totp/
//! ├── by-name/<item-label>.code
//! └── by-id/<hex-id>.code
//! ```
//!
//! Each `.code` file returns the current TOTP code (+ newline) when read.
//! Codes are computed dynamically on each `read()` — never cached.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use fuser::{
    AccessFlags, BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem,
    INodeNo, LockOwner, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyStatfs, Request,
};
use rosec_core::totp::TotpParams;
use tracing::warn;
use zeroize::Zeroizing;

use crate::fs::ArcFs;
use crate::naming::sanitise_filename;
use crate::tree::{self, SynthSnapshot};

const INO_ROOT: u64 = 1;
const INO_BY_NAME: u64 = 2;
const INO_BY_ID: u64 = 3;

const INO_DYNAMIC_START: u64 = 100;

static STATIC_DIRS: &[u64] = &[INO_ROOT, INO_BY_NAME, INO_BY_ID];

/// A TOTP entry stored in the filesystem snapshot.
pub struct TotpEntry {
    pub item_id: String,
    pub item_name: String,
    pub params: TotpParams,
}

impl std::fmt::Debug for TotpEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpEntry")
            .field("item_id", &self.item_id)
            .field("item_name", &self.item_name)
            .finish_non_exhaustive()
    }
}

fn totp_params_eq(a: &TotpParams, b: &TotpParams) -> bool {
    a.secret.as_slice() == b.secret.as_slice()
        && a.algorithm == b.algorithm
        && a.encoding == b.encoding
        && a.digits == b.digits
        && a.period == b.period
        && a.issuer == b.issuer
        && a.account == b.account
}

/// Snapshot of the TOTP filesystem.
///
/// Unlike the SSH FUSE, file content is NOT stored — codes are generated
/// dynamically from `TotpParams` on each `open()`.
struct Snapshot {
    /// Inode → TotpParams for dynamic code generation.
    params: HashMap<u64, TotpParams>,
    /// Predictable file size per inode: `digits + 1` (code + newline).
    file_sizes: HashMap<u64, u64>,
    /// Children of each directory: `(name, child_ino, is_dir)`.
    dir_children: HashMap<u64, Vec<(String, u64, bool)>>,
    /// Logical path `(parent_ino, filename)` mapped to its current inode.
    ino_by_path: HashMap<(u64, String), u64>,
    /// Strictly monotonic counter for dynamic inodes. Never reset so an old
    /// inode number can never alias a different entry or secret.
    next_ino: u64,
}

impl Default for Snapshot {
    fn default() -> Self {
        let mut snap = Self {
            params: HashMap::new(),
            file_sizes: HashMap::new(),
            dir_children: HashMap::new(),
            ino_by_path: HashMap::new(),
            next_ino: INO_DYNAMIC_START,
        };
        for &ino in STATIC_DIRS {
            snap.dir_children.insert(ino, Vec::new());
        }
        snap
    }
}

impl Snapshot {
    /// Reuse `prev`'s inode only when the same `(parent_ino, filename)` has
    /// identical `TotpParams`; otherwise allocate a fresh monotonic inode.
    fn alloc_ino(
        &mut self,
        prev: &Snapshot,
        parent_ino: u64,
        filename: &str,
        params: &TotpParams,
    ) -> u64 {
        let key = (parent_ino, filename.to_string());
        if let Some(&old_ino) = prev.ino_by_path.get(&key)
            && prev
                .params
                .get(&old_ino)
                .is_some_and(|old| totp_params_eq(old, params))
        {
            self.ino_by_path.insert(key, old_ino);
            return old_ino;
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        self.ino_by_path.insert(key, ino);
        ino
    }

    fn build<'a>(entries: impl IntoIterator<Item = &'a TotpEntry>, prev: &Snapshot) -> Self {
        let mut snap = Self {
            next_ino: prev.next_ino,
            ..Self::default()
        };

        let root = snap
            .dir_children
            .get_mut(&INO_ROOT)
            .expect("root initialised");
        root.push(("by-name".to_string(), INO_BY_NAME, true));
        root.push(("by-id".to_string(), INO_BY_ID, true));

        let mut sorted_entries: Vec<&TotpEntry> = entries.into_iter().collect();
        sorted_entries.sort_by(|a, b| {
            a.item_name
                .cmp(&b.item_name)
                .then_with(|| a.item_id.cmp(&b.item_id))
        });

        // Track used filenames per directory to detect collisions.
        let mut used_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut used_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

        for entry in sorted_entries {
            let size = (entry.params.digits + 1) as u64; // code + newline

            // by-name/<item-name>.code — dedup with numeric suffix on collision
            let base_name = sanitise_filename(&entry.item_name);
            let mut name_file = format!("{base_name}.code");
            let mut suffix = 1u32;
            while used_names.contains(&name_file) {
                name_file = format!("{base_name}_{suffix}.code");
                suffix += 1;
            }
            used_names.insert(name_file.clone());

            let ino_name = snap.alloc_ino(prev, INO_BY_NAME, &name_file, &entry.params);
            snap.params.insert(ino_name, entry.params.clone());
            snap.file_sizes.insert(ino_name, size);
            snap.dir_children
                .get_mut(&INO_BY_NAME)
                .expect("by-name initialised")
                .push((name_file, ino_name, false));

            // by-id/<hex-id>.code — ids should be unique but guard anyway
            let base_id = sanitise_filename(&entry.item_id);
            let mut id_file = format!("{base_id}.code");
            let mut suffix = 1u32;
            while used_ids.contains(&id_file) {
                id_file = format!("{base_id}_{suffix}.code");
                suffix += 1;
            }
            used_ids.insert(id_file.clone());

            let ino_id = snap.alloc_ino(prev, INO_BY_ID, &id_file, &entry.params);
            snap.params.insert(ino_id, entry.params.clone());
            snap.file_sizes.insert(ino_id, size);
            snap.dir_children
                .get_mut(&INO_BY_ID)
                .expect("by-id initialised")
                .push((id_file, ino_id, false));
        }

        snap
    }

    /// mtime for files: start of the current TOTP period.
    /// Changes every 30s so `watch cat` can detect refreshes.
    fn totp_mtime(&self, ino: u64) -> SystemTime {
        if let Some(p) = self.params.get(&ino) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let period_start = now - (now % p.period);
            UNIX_EPOCH + Duration::from_secs(period_start)
        } else {
            SystemTime::now()
        }
    }
}

impl SynthSnapshot for Snapshot {
    fn file_attr(&self, ino: u64) -> Option<FileAttr> {
        let (kind, size, nlink, mtime) = if STATIC_DIRS.contains(&ino) {
            (FileType::Directory, 4096u64, 2u32, SystemTime::now())
        } else {
            let size = *self.file_sizes.get(&ino)?;
            let mtime = self.totp_mtime(ino);
            (FileType::RegularFile, size, 1u32, mtime)
        };
        Some(tree::make_attr(INodeNo(ino), kind, size, nlink, mtime))
    }

    fn dir_children(&self, ino: u64) -> Option<&[(String, u64, bool)]> {
        self.dir_children.get(&ino).map(Vec::as_slice)
    }

    fn is_dir(&self, ino: u64) -> bool {
        STATIC_DIRS.contains(&ino)
    }

    fn parent_ino(&self, ino: u64) -> u64 {
        match ino {
            INO_ROOT => INO_ROOT,
            INO_BY_NAME | INO_BY_ID => INO_ROOT,
            _ => INO_ROOT,
        }
    }

    fn file_count(&self) -> u64 {
        self.params.len() as u64
    }
}

struct OpenTotpHandle {
    /// Inode this handle was opened against. Used to revoke handles when the
    /// entry is removed or replaced with new parameters.
    ino: u64,
    content: Zeroizing<Vec<u8>>,
}

struct OpenHandles {
    next_fh: u64,
    files: HashMap<u64, OpenTotpHandle>,
}

impl Default for OpenHandles {
    fn default() -> Self {
        Self {
            next_fh: 1,
            files: HashMap::new(),
        }
    }
}

/// The TOTP FUSE filesystem object.
///
/// Lock order: `snapshot` before `handles`.
pub struct TotpFuse {
    snapshot: RwLock<Snapshot>,
    handles: Mutex<OpenHandles>,
}

impl Default for TotpFuse {
    fn default() -> Self {
        Self {
            snapshot: RwLock::new(Snapshot::default()),
            handles: Mutex::new(OpenHandles::default()),
        }
    }
}

impl TotpFuse {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuild the snapshot from a new set of TOTP entries.
    pub fn update(&self, entries: &[TotpEntry]) {
        self.update_refs(&entries.iter().collect::<Vec<_>>());
    }

    /// Rebuild using borrowed entries without copying their secret parameters.
    ///
    /// Any open handles whose inode was removed or replaced are revoked so
    /// already-open descriptors fail closed instead of serving stale codes.
    pub fn update_refs(&self, entries: &[&TotpEntry]) {
        match self.snapshot.write() {
            Ok(mut guard) => {
                let snap = Snapshot::build(entries.iter().copied(), &guard);
                if let Ok(mut handles) = self.handles.lock() {
                    handles
                        .files
                        .retain(|_, h| snap.params.contains_key(&h.ino));
                }
                *guard = snap;
            }
            Err(e) => warn!("TOTP FUSE snapshot lock poisoned: {e}"),
        }
    }

    fn open_file(&self, ino: u64) -> Result<u64, Errno> {
        let snap = self.snapshot.read().map_err(|_| Errno::EIO)?;
        let params = snap.params.get(&ino).ok_or(Errno::ENOENT)?;
        let code = rosec_core::totp::generate_code_now(params).map_err(|e| {
            warn!(error = %e, "TOTP code generation failed");
            Errno::EIO
        })?;
        let content = Zeroizing::new(format!("{}\n", code.as_str()).into_bytes());
        let mut handles = self.handles.lock().map_err(|_| Errno::EIO)?;
        let fh = handles.next_fh;
        handles.next_fh = handles.next_fh.saturating_add(1);
        handles.files.insert(fh, OpenTotpHandle { ino, content });
        Ok(fh)
    }

    fn read_handle(&self, fh: u64, offset: u64, size: u32) -> Result<Zeroizing<Vec<u8>>, Errno> {
        let handles = self.handles.lock().map_err(|_| Errno::EIO)?;
        let handle = handles.files.get(&fh).ok_or(Errno::ESTALE)?;
        Ok(Zeroizing::new(
            tree::slice_bytes(&handle.content, offset, size).to_vec(),
        ))
    }

    fn release_handle(&self, fh: u64) {
        if let Ok(mut handles) = self.handles.lock() {
            handles.files.remove(&fh);
        }
    }
}

impl Filesystem for TotpFuse {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        tree::lookup(&self.snapshot, parent, name, reply);
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        tree::getattr(&self.snapshot, ino, reply);
    }

    fn access(&self, _req: &Request, ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        tree::access(&self.snapshot, ino, reply);
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        match self.open_file(ino.0) {
            Ok(fh) => tree::open_direct(fh, reply),
            Err(e) => reply.error(e),
        }
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        tree::opendir(&self.snapshot, ino, reply);
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        match self.read_handle(fh.0, offset, size) {
            Ok(bytes) => reply.data(&bytes),
            Err(e) => reply.error(e),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.release_handle(fh.0);
        reply.ok();
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        reply: ReplyDirectory,
    ) {
        tree::readdir(&self.snapshot, ino, offset, reply);
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        tree::statfs(&self.snapshot, reply);
    }
}

/// Handle to a mounted TOTP FUSE filesystem; unmounts on drop.
pub struct TotpMountHandle {
    session: Option<BackgroundSession>,
    pub fuse: Arc<TotpFuse>,
    mountpoint: PathBuf,
}

impl std::fmt::Debug for TotpMountHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpMountHandle")
            .field("mountpoint", &self.mountpoint)
            .finish_non_exhaustive()
    }
}

impl Drop for TotpMountHandle {
    fn drop(&mut self) {
        drop(self.session.take());
        let _ = std::process::Command::new("fusermount3")
            .args(["-u", self.mountpoint.to_string_lossy().as_ref()])
            .output();
    }
}

/// Mount the TOTP FUSE filesystem at `mountpoint`.
pub fn totp_mount(mountpoint: &Path) -> anyhow::Result<TotpMountHandle> {
    // Clean up stale FUSE mount from a previous crash.
    let mp = mountpoint.to_string_lossy();
    let _ = std::process::Command::new("fusermount3")
        .args(["-uz", mp.as_ref()])
        .output();

    if mountpoint.symlink_metadata().is_ok()
        && std::fs::read_dir(mountpoint).is_err()
        && std::fs::remove_dir(mountpoint).is_err()
    {
        let _ = std::process::Command::new("fusermount3")
            .args(["-u", mp.as_ref()])
            .output();
        let _ = std::fs::remove_dir(mountpoint);
    }

    std::fs::create_dir_all(mountpoint)
        .with_context(|| format!("create TOTP FUSE mountpoint {:?}", mountpoint))?;

    let fuse = Arc::new(TotpFuse::new());

    let mut config = Config::default();
    config.mount_options = crate::sandbox::mount_options("rosec-totp");
    config.acl = crate::sandbox::ACL;

    let fs_wrapper = ArcFs(Arc::clone(&fuse));
    let session = fuser::spawn_mount(fs_wrapper, mountpoint, &config)
        .with_context(|| format!("mount TOTP FUSE at {:?}", mountpoint))?;

    std::thread::sleep(std::time::Duration::from_millis(50));
    std::fs::read_dir(mountpoint).with_context(|| {
        format!(
            "TOTP FUSE health check failed: mount at {:?} is not responding",
            mountpoint
        )
    })?;

    Ok(TotpMountHandle {
        session: Some(session),
        fuse,
        mountpoint: mountpoint.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rosec_core::totp::{TotpAlgorithm, TotpEncoding};

    fn fixture_entry(id: &str, name: &str, secret: &[u8]) -> TotpEntry {
        TotpEntry {
            item_id: id.to_string(),
            item_name: name.to_string(),
            params: TotpParams {
                secret: Zeroizing::new(secret.to_vec()),
                algorithm: TotpAlgorithm::Sha1,
                encoding: TotpEncoding::Decimal,
                digits: 6,
                period: 30,
                issuer: None,
                account: None,
            },
        }
    }

    #[test]
    fn inodes_are_stable_and_handles_revoke_on_clear_or_change() {
        let fuse = TotpFuse::new();
        let entry_a = fixture_entry("id-a", "alpha", b"secret-alpha");
        let entry_b = fixture_entry("id-b", "beta", b"secret-beta");

        fuse.update(&[entry_a, entry_b]);
        let (alpha_ino_1, beta_ino_1) = {
            let snap = fuse.snapshot.read().unwrap();
            (
                snap.lookup_in_dir(INO_BY_NAME, "alpha.code").unwrap(),
                snap.lookup_in_dir(INO_BY_NAME, "beta.code").unwrap(),
            )
        };

        // Reordering entries keeps identical inodes.
        let entry_a = fixture_entry("id-a", "alpha", b"secret-alpha");
        let entry_b = fixture_entry("id-b", "beta", b"secret-beta");
        fuse.update(&[entry_b, entry_a]);
        {
            let snap = fuse.snapshot.read().unwrap();
            assert_eq!(
                snap.lookup_in_dir(INO_BY_NAME, "alpha.code").unwrap(),
                alpha_ino_1
            );
            assert_eq!(
                snap.lookup_in_dir(INO_BY_NAME, "beta.code").unwrap(),
                beta_ino_1
            );
        }

        // Open alpha.code, then rotate its secret. Inode changes and old handle is revoked.
        let fh = fuse.open_file(alpha_ino_1).unwrap();
        let first_read = fuse.read_handle(fh, 0, 16).unwrap();
        assert_eq!(first_read.len(), 7);

        let entry_a_rotated = fixture_entry("id-a", "alpha", b"secret-alpha-new");
        fuse.update(&[entry_a_rotated]);
        let alpha_ino_2 = {
            let snap = fuse.snapshot.read().unwrap();
            snap.lookup_in_dir(INO_BY_NAME, "alpha.code").unwrap()
        };
        assert_ne!(alpha_ino_2, alpha_ino_1);
        assert_ne!(alpha_ino_2, beta_ino_1);
        assert_eq!(fuse.read_handle(fh, 0, 16).unwrap_err(), Errno::ESTALE);

        // Open new handle, then clear (lock). Handle fails closed with ESTALE.
        let fh2 = fuse.open_file(alpha_ino_2).unwrap();
        fuse.update(&[]);
        assert_eq!(fuse.read_handle(fh2, 0, 16).unwrap_err(), Errno::ESTALE);
    }
}
