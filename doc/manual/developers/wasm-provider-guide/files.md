---
type: documentation
title: "Access files and watches"
---

## File I/O considerations

### WASI file access

Guest plugins access the filesystem through WASI, mediated by Extism's
`allowed_paths` manifest configuration.  Each allowed path maps a host
directory to a guest path.

**Error behaviour:**
- Permission denied, disk full, file not found: WASI returns an `errno`.
  The guest's Rust `std::fs` wraps this in `io::Error`.  **Not a trap.**
- Path outside `allowed_paths`: WASI returns `ENOTCAPABLE` or similar.
  **Not a trap.**

**The danger is `.unwrap()` on I/O errors, not the I/O errors themselves.**

### Network-backed filesystems (NFS, CIFS, FUSE)

If a guest accesses files on a network-backed mount via `allowed_paths`,
the failure mode is different from both HTTP errors and local file errors:

1. **Server unreachable**: the WASI `read()`/`write()` syscall blocks in
   host kernel code.  Extism's epoch-based timeout fires at WASM instruction
   boundaries, **but a blocked WASI syscall is executing host code, not WASM
   instructions**.  This means a hung NFS mount can block the plugin thread
   **indefinitely**, bypassing the timeout mechanism entirely.

2. **Server returns an error**: the kernel returns `EIO`, `ESTALE`, or
   similar.  WASI translates this to an `errno`.  The guest sees a normal
   `Err(io::Error)`.  **Not a trap** -- but only if the guest handles the
   error instead of panicking.

3. **Mitigation**: declare a TCP probe for the file server.  This catches
   "server completely down" before the guest attempts file I/O.  It does
   not protect against partial hangs (server accepts TCP connections but
   stalls on NFS read).

4. **Best practice**: if your provider needs network file access, consider
   using Extism's HTTP host function instead (which has the timeout) and
   have the host expose the file contents through a custom mechanism, rather
   than relying on WASI file I/O to a network mount.

**Example -- gnome-keyring on NFS home:**

The `rosec-gnome-keyring` plugin reads `~/.local/share/keyrings/*.keyring`
during `unlock` via `std::fs::read()`.  On a local filesystem this is fast
and reliable.  But if the home directory is NFS-mounted (common in
enterprise/university environments), resuming from sleep with the NFS
server unreachable would cause the `read()` to block the plugin thread
until the mount times out (which can be minutes with default NFS settings
like `timeo=600,retrans=2`).

The gnome-keyring plugin correctly handles `Err` from `std::fs::read()` --
it continues to the next keyring file and reports the error.  So if the
kernel eventually returns `EIO`/`ETIMEDOUT`, the plugin recovers.  But the
blocking period itself is uninterruptible by Extism.

For deployments on network mounts, a TCP probe for the file server (port
2049 for NFSv4, port 445 for CIFS) would prevent the blocking entirely by
failing fast at the readiness check stage.

### Path-scoped host imports (`host_file`, `host_watch`)

WASI's pre-open mechanism is directory-scoped, which is too broad for
providers that need a single user-configured file (e.g. a `.kdbx` database).
Two host imports give per-file scoping instead, registered in the
`extism:host/user` namespace:

| Import           | Args                | Returns                        | Purpose |
|------------------|---------------------|--------------------------------|---------|
| `file_read`      | `path: string`      | `bytes`                        | Read an allowlisted regular file up to 64 MiB. |
| `file_stat`      | `path: string`      | `{ mtime_secs, size }` JSON    | Stat without reading. Used for cheap mtime-poll cache invalidation. |
| `register_watch` | `path: string`      | `()`                           | Subscribe to inotify-style change events. Path must be in the same allow-list. |

The host populates the allow-list from the provider's config (e.g.
`path = "..."` and `key_file = "..."` for `keepassxc-file`); paths are
canonicalised, so symlinks and `..` traversal can't escape.

`register_watch` is asynchronous: the host runs a `notify::RecommendedWatcher`
per provider and dispatches change events back to the guest by calling its
`on_path_changed(WatchEvent)` plugin export. Events are coalesced inside a
500 ms quiet window so a single editor save (which often fires Modify +
Create + Chmod) only produces one guest call. The guest's handler should be
idempotent — typically just invalidate any cached state and let the next
`sync()` re-read.

The reference implementation is `rosec-keepassxc-file` in the rosec repo;
end-user setup is documented at [providers/keepassxc-file](../../../providers/keepassxc-file/).
