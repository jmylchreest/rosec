//! FUSE filesystem implementation.
//!
//! Presents a read-only virtual filesystem:
//!
//! ```text
//! /                         ino 1  (root)
//! ├── keys/                 ino 2
//! │   ├── by-name/          ino 3
//! │   │   └── <name>.pub    ino 100+
//! │   ├── by-fingerprint/   ino 4
//! │   │   └── <fp>.pub      ino 100+
//! │   └── by-host/          ino 5
//! │       └── <host>.pub    ino 100+
//! ├── config.d/             ino 6
//! │   └── <stem>.conf       ino 100+
//! └── allowed_signers       ino 7  (synthesised; only keys with
//!                                   `custom.ssh_signing_principal`
//!                                   land here, one line per
//!                                   principal × key pair)
//! ```
//!
//! The snapshot is rebuilt each time [`SshFuse::update`] is called.  All
//! filesystem methods share the snapshot via `RwLock<Snapshot>`.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use fuser::{
    AccessFlags, BackgroundSession, Config, Errno, FileAttr, FileHandle, FileType, Filesystem,
    INodeNo, LockOwner, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyStatfs, Request,
};
use rosec_ssh_agent::KeyEntry;
use tracing::warn;

use crate::config::build_public_config_snippets;
use crate::fs::ArcFs;
use crate::naming::{normalise_host_pattern, sanitise_filename};
use crate::tree::{self, SynthSnapshot};

// Well-known inode numbers for static directories
const INO_ROOT: u64 = 1;
const INO_KEYS: u64 = 2;
const INO_BY_NAME: u64 = 3;
const INO_BY_FINGERPRINT: u64 = 4;
const INO_BY_HOST: u64 = 5;
const INO_CONFIG_D: u64 = 6;
/// Static inode for the synthesised `allowed_signers` file at the root.
/// Reserved a fixed number rather than allocating dynamically so the file
/// has a stable path/inode across rebuilds (matters for `gpg.ssh.allowedSignersFile`
/// being pinned by users to this path).
const INO_ALLOWED_SIGNERS: u64 = 7;

/// First inode for dynamic entries (files).
const INO_DYNAMIC_START: u64 = 100;

static STATIC_DIRS: &[u64] = &[
    INO_ROOT,
    INO_KEYS,
    INO_BY_NAME,
    INO_BY_FINGERPRINT,
    INO_BY_HOST,
    INO_CONFIG_D,
];

/// Owned metadata used to build the SSH filesystem after releasing the key store.
/// Private keys stay in the agent.
pub struct SshFuseEntry {
    item_id: String,
    pub(crate) item_name: String,
    provider_id: String,
    fingerprint: String,
    public_key_openssh: String,
    pub(crate) ssh_hosts: Vec<String>,
    signing_principals: Vec<String>,
    pub(crate) ssh_user: Option<String>,
    pub(crate) require_confirm: bool,
    pub revision_date: Option<SystemTime>,
}

impl From<&KeyEntry> for SshFuseEntry {
    fn from(entry: &KeyEntry) -> Self {
        Self {
            item_id: entry.item_id.clone(),
            item_name: entry.item_name.clone(),
            provider_id: entry.provider_id.clone(),
            fingerprint: entry.fingerprint.clone(),
            public_key_openssh: entry.public_key_openssh.clone(),
            ssh_hosts: entry.ssh_hosts.clone(),
            signing_principals: entry.signing_principals.clone(),
            ssh_user: entry.ssh_user.clone(),
            require_confirm: entry.require_confirm,
            revision_date: entry.revision_date,
        }
    }
}

impl Drop for SshFuseEntry {
    fn drop(&mut self) {
        // Keep the agent's item-name scrubbing policy for this temporary copy.
        zeroize::Zeroize::zeroize(&mut self.item_name);
    }
}

/// A file entry in the virtual filesystem.
#[derive(Debug, Clone)]
struct VirtFile {
    content: Arc<[u8]>,
}

/// Snapshot of the virtual filesystem built from the current key store state.
#[derive(Debug)]
struct Snapshot {
    /// All virtual files, indexed by inode.
    files: HashMap<u64, VirtFile>,
    /// Children of each directory inode: (name, child_ino, is_dir).
    dir_children: HashMap<u64, Vec<(String, u64, bool)>>,
    /// Logical path `(parent_ino, filename)` mapped to its current inode.
    ino_by_path: HashMap<(u64, String), u64>,
    /// Strictly monotonic counter for dynamic inodes. Never reset so an old
    /// inode number can never alias a different file or revision.
    next_ino: u64,
    /// Modification time for all entries.
    mtime: SystemTime,
}

impl Default for Snapshot {
    fn default() -> Self {
        let mut snap = Self {
            files: HashMap::new(),
            dir_children: HashMap::new(),
            ino_by_path: HashMap::new(),
            next_ino: INO_DYNAMIC_START,
            mtime: UNIX_EPOCH,
        };
        for &ino in STATIC_DIRS {
            snap.dir_children.insert(ino, Vec::new());
        }
        snap
    }
}

impl Snapshot {
    /// Reuse `prev`'s inode only when the same `(parent_ino, filename)` has
    /// identical bytes; otherwise allocate a fresh monotonic inode number.
    fn alloc_ino(
        &mut self,
        prev: &Snapshot,
        parent_ino: u64,
        filename: &str,
        content: &[u8],
    ) -> u64 {
        let key = (parent_ino, filename.to_string());
        if let Some(&old_ino) = prev.ino_by_path.get(&key)
            && prev
                .files
                .get(&old_ino)
                .is_some_and(|f| f.content.as_ref() == content)
        {
            self.ino_by_path.insert(key, old_ino);
            return old_ino;
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.saturating_add(1);
        self.ino_by_path.insert(key, ino);
        ino
    }

    /// The first entry in sorted order owns each normalised public-key path.
    /// Only the previous snapshot participates in inode reuse.
    fn insert_public_key(
        &mut self,
        prev: &Snapshot,
        parent: u64,
        filename: String,
        content: &Arc<[u8]>,
    ) {
        let path = (parent, filename);
        if self.ino_by_path.contains_key(&path) {
            return;
        }
        let ino = self.alloc_ino(prev, parent, &path.1, content);
        self.files.insert(
            ino,
            VirtFile {
                content: Arc::clone(content),
            },
        );
        self.dir_children
            .get_mut(&parent)
            .expect("key directory initialised")
            .push((path.1, ino, false));
    }

    fn build(
        entries: &[SshFuseEntry],
        agent_sock: &Path,
        keys_by_name_dir: &Path,
        prev: &Snapshot,
    ) -> Self {
        let mtime = SystemTime::now();
        let mut snap = Snapshot {
            files: HashMap::new(),
            dir_children: HashMap::new(),
            ino_by_path: HashMap::new(),
            next_ino: prev.next_ino,
            mtime,
        };
        for &ino in STATIC_DIRS {
            snap.dir_children.insert(ino, Vec::new());
        }

        let mut sorted_entries: Vec<_> = entries.iter().collect();
        sorted_entries.sort_by(|a, b| {
            a.item_name
                .cmp(&b.item_name)
                .then_with(|| a.item_id.cmp(&b.item_id))
                .then_with(|| a.provider_id.cmp(&b.provider_id))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });

        let root = snap
            .dir_children
            .get_mut(&INO_ROOT)
            .expect("root initialised");
        root.push(("keys".to_string(), INO_KEYS, true));
        root.push(("config.d".to_string(), INO_CONFIG_D, true));
        root.push(("allowed_signers".to_string(), INO_ALLOWED_SIGNERS, false));
        let keys = snap
            .dir_children
            .get_mut(&INO_KEYS)
            .expect("keys initialised");
        keys.push(("by-name".to_string(), INO_BY_NAME, true));
        keys.push(("by-fingerprint".to_string(), INO_BY_FINGERPRINT, true));
        keys.push(("by-host".to_string(), INO_BY_HOST, true));

        for entry in &sorted_entries {
            let pubkey: Arc<[u8]> = Arc::from(entry.public_key_openssh.as_bytes());

            snap.insert_public_key(
                prev,
                INO_BY_NAME,
                format!("{}.pub", sanitise_filename(&entry.item_name)),
                &pubkey,
            );
            snap.insert_public_key(
                prev,
                INO_BY_FINGERPRINT,
                format!("{}.pub", sanitise_filename(&entry.fingerprint)),
                &pubkey,
            );
            for host in &entry.ssh_hosts {
                snap.insert_public_key(
                    prev,
                    INO_BY_HOST,
                    format!("{}.pub", normalise_host_pattern(host)),
                    &pubkey,
                );
            }
        }

        // config.d/ snippets
        let snippets = build_public_config_snippets(&sorted_entries, agent_sock, keys_by_name_dir);
        for snippet in snippets {
            let filename = format!("{}.conf", snippet.filename_stem);
            let content: Arc<[u8]> = Arc::from(snippet.content.into_bytes());
            let ino = snap.alloc_ino(prev, INO_CONFIG_D, &filename, &content);
            snap.files.insert(ino, VirtFile { content });
            snap.dir_children
                .get_mut(&INO_CONFIG_D)
                .expect("config.d initialised")
                .push((filename, ino, false));
        }

        // `/allowed_signers` — one `<principal> namespaces="git" <key>`
        // line per (principal × public-key) pair, dedup'd, only for keys
        // that carry at least one `custom.ssh_signing_principal`.  Empty
        // is fine: git treats it as "no key trusted", which is the
        // correct fail-closed behaviour before the user opts any key in.
        let mut allowed_lines: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();
        for entry in &sorted_entries {
            if entry.signing_principals.is_empty() {
                continue;
            }
            let pubkey_line = entry.public_key_openssh.trim();
            if pubkey_line.is_empty() || pubkey_line.chars().any(char::is_control) {
                continue;
            }
            for principal in &entry.signing_principals {
                let principal = principal.trim();
                if principal.is_empty()
                    || !principal
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-@+".contains(&byte))
                {
                    continue;
                }
                if !seen.insert((principal.to_string(), pubkey_line.to_string())) {
                    continue;
                }
                allowed_lines.push(format!("{principal} namespaces=\"git\" {pubkey_line}"));
            }
        }
        let allowed_content = if allowed_lines.is_empty() {
            // Keep a marker so users opening the file see what it's for.
            String::from(
                "# rosec allowed_signers — populated from items with\n\
                 # `custom.ssh_signing_principal` (or its dash spelling).\n\
                 # See `gpg.ssh.allowedSignersFile` in git's docs.\n",
            )
        } else {
            let mut out = allowed_lines.join("\n");
            out.push('\n');
            out
        };
        snap.files.insert(
            INO_ALLOWED_SIGNERS,
            VirtFile {
                content: Arc::from(allowed_content.into_bytes()),
            },
        );

        snap
    }
}

impl SynthSnapshot for Snapshot {
    fn file_attr(&self, ino: u64) -> Option<FileAttr> {
        let (kind, size, nlink) = match ino {
            INO_ROOT | INO_KEYS | INO_BY_NAME | INO_BY_FINGERPRINT | INO_BY_HOST | INO_CONFIG_D => {
                (FileType::Directory, 4096u64, 2u32)
            }
            _ => {
                let f = self.files.get(&ino)?;
                (FileType::RegularFile, f.content.len() as u64, 1u32)
            }
        };
        Some(tree::make_attr(INodeNo(ino), kind, size, nlink, self.mtime))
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
            INO_KEYS | INO_CONFIG_D | INO_ALLOWED_SIGNERS => INO_ROOT,
            INO_BY_NAME | INO_BY_FINGERPRINT | INO_BY_HOST => INO_KEYS,
            _ => INO_ROOT,
        }
    }

    fn file_count(&self) -> u64 {
        self.files.len() as u64
    }
}

struct OpenHandles {
    next_fh: u64,
    files: HashMap<u64, Arc<[u8]>>,
}

impl Default for OpenHandles {
    fn default() -> Self {
        Self {
            next_fh: 1,
            files: HashMap::new(),
        }
    }
}

/// The FUSE filesystem object.
///
/// `Filesystem` in fuser 0.17 takes `&self` — interior mutability via
/// `RwLock` lets us swap the snapshot on updates.
///
/// Lock order: `snapshot` before `handles`.
pub struct SshFuse {
    snapshot: RwLock<Snapshot>,
    handles: Mutex<OpenHandles>,
    agent_sock: PathBuf,
    keys_by_name_dir: PathBuf,
}

impl SshFuse {
    /// Create a new filesystem with an empty snapshot.
    pub fn new(agent_sock: PathBuf, keys_by_name_dir: PathBuf) -> Self {
        Self {
            snapshot: RwLock::new(Snapshot::default()),
            handles: Mutex::new(OpenHandles::default()),
            agent_sock,
            keys_by_name_dir,
        }
    }

    /// Rebuild the snapshot from a new set of key entries.
    ///
    /// Call this after each vault sync or lock/unlock event.
    pub fn update(&self, entries: &[&KeyEntry]) {
        let public: Vec<_> = entries.iter().copied().map(SshFuseEntry::from).collect();
        self.update_public(&public);
    }

    /// Rebuild from metadata captured while the agent's key store was readable.
    pub fn update_public(&self, entries: &[SshFuseEntry]) {
        match self.snapshot.write() {
            Ok(mut guard) => {
                let snap =
                    Snapshot::build(entries, &self.agent_sock, &self.keys_by_name_dir, &guard);
                *guard = snap;
            }
            Err(e) => warn!("FUSE snapshot lock poisoned: {e}"),
        }
    }

    fn open_file(&self, ino: u64) -> Result<u64, Errno> {
        let content = {
            let snap = self.snapshot.read().map_err(|_| Errno::EIO)?;
            snap.files
                .get(&ino)
                .map(|f| Arc::clone(&f.content))
                .ok_or(Errno::ENOENT)?
        };
        let mut handles = self.handles.lock().map_err(|_| Errno::EIO)?;
        let fh = handles.next_fh;
        handles.next_fh = handles.next_fh.saturating_add(1);
        handles.files.insert(fh, content);
        Ok(fh)
    }

    fn get_handle(&self, fh: u64) -> Result<Arc<[u8]>, Errno> {
        let handles = self.handles.lock().map_err(|_| Errno::EIO)?;
        handles.files.get(&fh).map(Arc::clone).ok_or(Errno::ESTALE)
    }

    fn release_handle(&self, fh: u64) {
        if let Ok(mut handles) = self.handles.lock() {
            handles.files.remove(&fh);
        }
    }
}

impl Filesystem for SshFuse {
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
        match self.get_handle(fh.0) {
            Ok(bytes) => tree::read_slice(&bytes, offset, size, reply),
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

/// A handle to a mounted FUSE filesystem.
///
/// The mount owns only the filesystem. Its lifetime is independent of the
/// SSH listener, which owns the socket named in the generated configuration.
pub struct MountHandle {
    session: Option<BackgroundSession>,
    /// Shared reference to the filesystem for calling [`SshFuse::update`].
    pub fuse: Arc<SshFuse>,
    mountpoint: PathBuf,
}

impl std::fmt::Debug for MountHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountHandle")
            .field("mountpoint", &self.mountpoint)
            .finish_non_exhaustive()
    }
}

impl Drop for MountHandle {
    fn drop(&mut self) {
        // Drop the BackgroundSession first — this signals the FUSE thread to
        // stop and performs the kernel unmount via the fuser drop handler.
        drop(self.session.take());

        // Belt-and-suspenders: also call fusermount3 -u in case the above
        // didn't fully clean up (e.g. when the process is killed).
        let _ = std::process::Command::new("fusermount3")
            .args(["-u", self.mountpoint.to_string_lossy().as_ref()])
            .output();
    }
}

/// Mount the FUSE filesystem at `mountpoint` and return a [`MountHandle`].
///
/// The mount is read-only and restricted to the owner (`SessionACL::Owner`).
/// `AutoUnmount` is intentionally omitted — it is incompatible with
/// `SessionACL::Owner` in fuser 0.17.  Cleanup is handled by [`MountHandle`]'s
/// `Drop` impl instead.
pub fn mount(mountpoint: &Path, agent_sock: PathBuf) -> anyhow::Result<MountHandle> {
    // Clean up any stale FUSE mount from a previous crashed instance.
    //
    // After a daemon crash the kernel still sees a FUSE mount whose session is
    // gone, so any access returns ENOTCONN ("Transport endpoint is not
    // connected").  `create_dir_all` then fails with EEXIST because the path
    // exists but isn't a usable directory.
    //
    // Strategy:
    //   1. Always attempt `fusermount3 -uz` (lazy unmount).  Harmless if
    //      nothing is mounted.
    //   2. Probe with `symlink_metadata` (lstat, does not traverse mounts).
    //      If the path exists but `read_dir` fails, it is stale — remove it.
    //   3. If `remove_dir` fails (e.g. still mounted), try `fusermount3 -u`
    //      (synchronous unmount) as a fallback, then remove again.
    let mp = mountpoint.to_string_lossy();
    let _ = std::process::Command::new("fusermount3")
        .args(["-uz", mp.as_ref()])
        .output();

    // symlink_metadata uses lstat which succeeds on stale FUSE mounts
    // (unlike stat/exists which fail with ENOTCONN).
    if mountpoint.symlink_metadata().is_ok() && std::fs::read_dir(mountpoint).is_err() {
        // Path exists but is broken — remove it.
        if std::fs::remove_dir(mountpoint).is_err() {
            // remove_dir can fail if still mounted; try synchronous unmount.
            let _ = std::process::Command::new("fusermount3")
                .args(["-u", mp.as_ref()])
                .output();
            let _ = std::fs::remove_dir(mountpoint);
        }
    }

    std::fs::create_dir_all(mountpoint)
        .with_context(|| format!("create FUSE mountpoint {:?}", mountpoint))?;

    let keys_by_name_dir = mountpoint.join("keys").join("by-name");
    let fuse = Arc::new(SshFuse::new(agent_sock, keys_by_name_dir));

    let mut config = Config::default();
    config.mount_options = crate::sandbox::mount_options("rosec-ssh");
    config.acl = crate::sandbox::ACL;

    let fs_wrapper = ArcFs(Arc::clone(&fuse));
    let session = fuser::spawn_mount(fs_wrapper, mountpoint, &config)
        .with_context(|| format!("mount FUSE at {:?}", mountpoint))?;

    // Health check: verify the FUSE session is actually serving requests.
    // spawn_mount2 can return Ok even when the background session thread
    // dies immediately (e.g. under certain systemd hardening directives),
    // leaving a stale "Transport endpoint is not connected" mount.
    // A small delay gives the background thread time to initialise.
    std::thread::sleep(std::time::Duration::from_millis(50));
    std::fs::read_dir(mountpoint).with_context(|| {
        format!(
            "FUSE health check failed: mount at {:?} is not responding \
             (the background session may have died)",
            mountpoint
        )
    })?;

    Ok(MountHandle {
        session: Some(session),
        fuse,
        mountpoint: mountpoint.to_path_buf(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rosec_ssh_agent::keystore::build_entry;
    use ssh_key::{PrivateKey, private::Ed25519Keypair};

    #[test]
    fn snapshot_exports_public_keys_config_and_allowed_signers() {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[42; 32]));
        let entry = build_entry(
            key,
            "item-id".into(),
            "fixture".into(),
            "provider".into(),
            vec!["example.test".into()],
            vec!["fixture@example.test".into()],
            Some("fixture-user".into()),
            false,
            None,
        )
        .unwrap();
        let socket = Path::new("/run/user/1000/rosec/agent.sock");
        let by_name = Path::new("/run/user/1000/rosec/ssh/keys/by-name");
        let prev = Snapshot::default();
        let snapshot = Snapshot::build(&[SshFuseEntry::from(&entry)], socket, by_name, &prev);
        for dir in [INO_BY_NAME, INO_BY_FINGERPRINT, INO_BY_HOST] {
            let children = &snapshot.dir_children[&dir];
            assert_eq!(children.len(), 1);
            assert!(!children[0].2);
            assert_eq!(
                snapshot.files[&children[0].1].content.as_ref(),
                entry.public_key_openssh.as_bytes()
            );
        }
        let config_entries = &snapshot.dir_children[&INO_CONFIG_D];
        assert_eq!(config_entries.len(), 1);
        let config = std::str::from_utf8(&snapshot.files[&config_entries[0].1].content).unwrap();
        assert!(config.contains("Host example.test"));
        assert!(config.contains("User fixture-user"));
        assert!(config.contains(&format!("IdentityAgent \"{}\"", socket.display())));
        assert!(config.contains(&format!(
            "IdentityFile \"{}/fixture.pub\"",
            by_name.display()
        )));
        assert!(config.contains("IdentitiesOnly yes"));
        assert_eq!(
            snapshot.files[&INO_ALLOWED_SIGNERS].content.as_ref(),
            format!(
                "fixture@example.test namespaces=\"git\" {}\n",
                entry.public_key_openssh
            )
            .as_bytes()
        );

        let cleared = Snapshot::build(&[], socket, by_name, &snapshot);
        for dir in [INO_BY_NAME, INO_BY_FINGERPRINT, INO_BY_HOST, INO_CONFIG_D] {
            assert!(cleared.dir_children[&dir].is_empty());
        }
        let allowed = std::str::from_utf8(&cleared.files[&INO_ALLOWED_SIGNERS].content).unwrap();
        assert!(allowed.lines().all(|line| line.starts_with('#')));
    }

    #[test]
    fn by_name_deduplicates_identical_item_names() {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
        let entry1 = build_entry(
            key.clone(),
            "item-1".into(),
            "shared-name".into(),
            "provider".into(),
            vec![],
            vec![],
            None,
            false,
            None,
        )
        .unwrap();
        let entry2 = build_entry(
            key,
            "item-2".into(),
            "shared-name".into(),
            "provider".into(),
            vec![],
            vec![],
            None,
            false,
            None,
        )
        .unwrap();
        let socket = Path::new("/run/user/1000/rosec/agent.sock");
        let by_name = Path::new("/run/user/1000/rosec/ssh/keys/by-name");
        let prev = Snapshot::default();
        let snapshot = Snapshot::build(
            &[SshFuseEntry::from(&entry1), SshFuseEntry::from(&entry2)],
            socket,
            by_name,
            &prev,
        );
        let children = &snapshot.dir_children[&INO_BY_NAME];
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].0, "shared-name.pub");
    }

    #[test]
    fn colliding_public_paths_keep_the_first_sorted_key_and_reuse_only_identical_inodes() {
        let entry = |suffix: &str| SshFuseEntry {
            item_name: format!("name{suffix}"),
            item_id: suffix.into(),
            provider_id: "vault".into(),
            fingerprint: format!("fp{suffix}"),
            public_key_openssh: format!("key{suffix}"),
            ssh_hosts: vec!["*.example".into(), "_star.example".into()],
            signing_principals: Vec::new(),
            ssh_user: None,
            require_confirm: false,
            revision_date: None,
        };
        // '/' and ':' both sanitise to '_'. Sorting selects '/' first.
        let fuse = SshFuse::new("/agent".into(), "/keys".into());
        fuse.update_public(&[entry(":"), entry("/")]);
        let dirs = [INO_BY_NAME, INO_BY_FINGERPRINT, INO_BY_HOST];
        let inodes = {
            let snap = fuse.snapshot.read().unwrap();
            dirs.map(|dir| {
                let files = &snap.dir_children[&dir];
                assert_eq!(files.len(), 1);
                let ino = files[0].1;
                assert_eq!(snap.files[&ino].content.as_ref(), b"key/");
                ino
            })
        };

        fuse.update_public(&[entry("/"), entry(":")]);
        for (dir, ino) in dirs.into_iter().zip(inodes) {
            assert_eq!(fuse.snapshot.read().unwrap().dir_children[&dir][0].1, ino);
        }
        fuse.update_public(&[entry(":")]);
        let snap = fuse.snapshot.read().unwrap();
        for (dir, old_ino) in dirs.into_iter().zip(inodes) {
            let ino = snap.dir_children[&dir][0].1;
            assert_ne!(ino, old_ino);
            assert_eq!(snap.files[&ino].content.as_ref(), b"key:");
        }
    }

    #[test]
    fn inodes_are_stable_for_unchanged_files_and_never_reused_on_change() {
        let socket = Path::new("/run/user/1000/rosec/agent.sock");
        let by_name = Path::new("/run/user/1000/rosec/ssh/keys/by-name");
        let entry_a = build_entry(
            PrivateKey::from(Ed25519Keypair::from_seed(&[1; 32])),
            "id-a".into(),
            "alpha".into(),
            "provider".into(),
            vec!["alpha.test".into()],
            vec![],
            Some("root".into()),
            false,
            None,
        )
        .unwrap();
        let entry_b = build_entry(
            PrivateKey::from(Ed25519Keypair::from_seed(&[2; 32])),
            "id-b".into(),
            "beta".into(),
            "provider".into(),
            vec!["beta.test".into()],
            vec![],
            Some("root".into()),
            false,
            None,
        )
        .unwrap();

        let fuse = SshFuse::new(socket.to_path_buf(), by_name.to_path_buf());
        fuse.update(&[&entry_a, &entry_b]);
        let (alpha_ino_1, beta_ino_1, alpha_bytes_1) = {
            let snap = fuse.snapshot.read().unwrap();
            let a = snap.lookup_in_dir(INO_CONFIG_D, "alpha.conf").unwrap();
            let b = snap.lookup_in_dir(INO_CONFIG_D, "beta.conf").unwrap();
            (a, b, snap.files[&a].content.clone())
        };

        // Reordering input entries keeps identical inodes.
        fuse.update(&[&entry_b, &entry_a]);
        {
            let snap = fuse.snapshot.read().unwrap();
            assert_eq!(
                snap.lookup_in_dir(INO_CONFIG_D, "alpha.conf").unwrap(),
                alpha_ino_1
            );
            assert_eq!(
                snap.lookup_in_dir(INO_CONFIG_D, "beta.conf").unwrap(),
                beta_ino_1
            );
        }

        // Open alpha.conf, then replace it with shorter content and remove beta.
        let fh = fuse.open_file(alpha_ino_1).unwrap();
        let entry_a_changed = build_entry(
            PrivateKey::from(Ed25519Keypair::from_seed(&[1; 32])),
            "id-a".into(),
            "alpha".into(),
            "provider".into(),
            vec!["a.t".into()],
            vec![],
            None,
            false,
            None,
        )
        .unwrap();
        fuse.update(&[&entry_a_changed]);

        let alpha_ino_2 = {
            let snap = fuse.snapshot.read().unwrap();
            snap.lookup_in_dir(INO_CONFIG_D, "alpha.conf").unwrap()
        };
        assert_ne!(alpha_ino_2, alpha_ino_1);
        assert_ne!(alpha_ino_2, beta_ino_1);

        // Open handle still reads the complete original snapshot bytes.
        let opened_bytes = fuse.get_handle(fh).unwrap();
        assert_eq!(opened_bytes.as_ref(), alpha_bytes_1.as_ref());

        // After release, reading the closed handle fails with ESTALE.
        fuse.release_handle(fh);
        assert_eq!(fuse.get_handle(fh).unwrap_err(), Errno::ESTALE);
    }
}
