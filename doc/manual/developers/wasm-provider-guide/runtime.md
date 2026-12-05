---
type: documentation
title: "Handle failures and lifecycle"
---

## Error handling rules

### The cardinal rule: never panic in production paths

The `#[plugin_fn]` macro does **not** catch panics.  A panic in guest code
becomes a WASM `unreachable` trap that corrupts the plugin's internal state
(linear memory, globals, mutex guards).  The host will detect this and
recreate the plugin, but the current call fails and any unlocked vault state
is lost.

**Concrete rules:**

1. **Never use `.unwrap()` or `.expect()` on fallible operations.**
   Use `?` with proper error conversion, or return an error response.

2. **Always return application errors as `Ok(Json(Response { ok: false, ... }))`.**
   The host protocol distinguishes:
   - `Ok(Json(...))` with `ok: false` = application error (wrong password,
     not found, locked, etc.).  No trap, no recreation.
   - `Err` from `plugin.call()` = WASM-level failure.  Triggers plugin
     recreation.

3. **Handle all I/O errors explicitly.**
   File I/O through WASI returns `errno` codes that Rust's `std::fs` wraps
   in `io::Error`.  These are *not* traps.  But if you `.unwrap()` them,
   the panic *becomes* a trap.

### What causes traps (non-exhaustive)

| Source | Examples | Guest can prevent? |
|--------|----------|--------------------|
| Guest panic | `.unwrap()` on `None`/`Err`, array OOB, explicit `panic!()` | **Yes** |
| HTTP host function | Disallowed destination, invalid request, response too large | Validate requests and bound responses |
| Execution timeout | Extism epoch interrupt (180s default; 60s for Proton Pass) | Avoid long computations |
| OOM | WASM linear memory exhausted | Avoid unbounded allocations |
| Variable store | `var_set` when store is full | Check capacity |

### Recoverable HTTP failures

rosec overrides Extism's HTTP host functions. DNS, TLS, connection failures,
request timeouts, and interrupted response bodies return status `0`, an empty
body, and no headers. Check `response.status_code()` even when `http::request()`
returns `Ok`. Status `0` means no complete response was received; return an
application error with `error_kind: Unavailable` and retain the current vault.
The host marks failed syncs as cached and retries through background sync.

Scheduled remote-change checks and notification-triggered syncs share one
per-provider retry gate. A failed attempt delays further automatic requests
for 30 seconds, doubling after consecutive failures up to 5 minutes. The
delay starts when the attempt finishes, and concurrent triggers are skipped.
Successful sync or a fresh unlock resets the backoff; manual sync can bypass
the delay. Cached-mode scheduling does not bypass this gate.

Temporary server responses such as HTTP 429 and 5xx should also be recoverable.
Reserve `AuthFailed` for confirmed credential rejection, since the daemon locks
providers on that error. Bitwarden refresh uses the structured `invalid_grant`
response to identify an unusable refresh credential.
Credential rejection stops automatic retries until a fresh unlock or successful
manual sync, even if the provider's lock operation fails.

Policy violations, response-size limits, cancellation, and expiry of the whole
guest execution deadline still fail the WASM call and discard the instance.

## Readiness probes

### Purpose

Readiness probes are declarative connectivity checks that the host evaluates
natively (no WASM execution) before calling network-facing guest functions.
They avoid unnecessary guest calls and allow prompt offline-cache fallback
when the network is unavailable, such as after laptop resume before WiFi reconnects.
A successful probe does not guarantee that a later request will succeed.

### How to declare them

Export a `readiness_probes` function that returns `ReadinessProbesResponse`:

```rust
#[plugin_fn]
pub fn readiness_probes(_input: ()) -> FnResult<Json<ReadinessProbesResponse>> {
    let guard = STATE.lock();
    let Some(state) = guard.as_ref() else {
        return Ok(Json(ReadinessProbesResponse { probes: vec![] }));
    };

    let url = format!(
        "{}/.well-known/openid-configuration",
        state.config.urls.identity_url
    );

    Ok(Json(ReadinessProbesResponse {
        probes: vec![ReadinessProbe::Http {
            url,
            method: "HEAD".to_string(),
            expected_status: Some(200),
            timeout_secs: 5,
        }],
    }))
}
```

### Probe types

```rust
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReadinessProbe {
    Http {
        url: String,
        method: String,          // default: "HEAD"
        expected_status: Option<u16>, // omitted: 200, JSON null: any HTTP response
        timeout_secs: u32,       // default: 5
    },
    Tcp {
        host: String,
        port: u16,
        timeout_secs: u32,       // default: 5
    },
}
```

### When to declare probes

- **Your plugin makes HTTP calls** (most providers): declare an HTTP probe
  for the primary API endpoint.  Choose a lightweight health-check URL
  (e.g. `/.well-known/openid-configuration`, `/alive`, `/health`).

- **Your plugin accesses network-backed filesystems** (NFS, CIFS, FUSE):
  declare a TCP probe for the file server's host:port.  This catches
  "server unreachable" before a WASI `read()`/`write()` call hangs.

- **Your plugin only accesses local files on a guaranteed-local filesystem**:
  no probes needed.  WASI file errors return `errno` codes, not traps.

- **Your plugin accesses local files that *might* be on a network mount**:
  consider a TCP probe.  For example, `rosec-gnome-keyring` reads
  `~/.local/share/keyrings/*.keyring` via WASI.  On a typical desktop this
  is local ext4/btrfs and needs no probe.  But in enterprise environments
  the home directory may live on NFS/CIFS -- in that case, the file read
  during `unlock` would hang indefinitely if the server is unreachable
  (see "Network-backed filesystems" below).

### Security constraint

Probe targets are validated against the host's effective
`allowed_hosts` list (sourced from the policy sidecar's
`[network].allowed_hosts`, optionally extended or replaced by the user
via `config.toml`) using the same glob matching Extism uses. A probe
whose hostname doesn't match is rejected at evaluation time. This
prevents a malicious guest from probing arbitrary internal hosts. See
[WASM policy sidecar](../../wasm-policy-sidecar/) for how the
allow-list is sourced.

**Glob wildcard semantics:** The `glob` crate's `*` matches `.` characters,
so `*.example.com` is a _deep_ wildcard — it matches `foo.example.com`
**and** `foo.bar.example.com`.  Use exact hostnames where possible (e.g.
`vault.bitwarden.com`) and only use wildcards when the provider genuinely
needs to reach variable subdomains (e.g. self-hosted instances).  The host
performs an exact `glob::Pattern::matches()` check against the probe URL's
hostname.

## Plugin lifecycle and recreation

### What happens after a trap

1. The host detects `plugin.call()` returned `Err` (any WASM-level failure).
2. The host creates a fresh `Plugin` from the stored `Manifest`.
3. The host calls `init` on the new plugin with the same configuration.
4. The new plugin starts in a **locked** state (no auth, no cached data).
5. The original error is returned to the caller.
6. The next `unlock` call will re-authenticate and re-sync.

**The guest does not need to do anything for recreation to work.**  The host
handles it transparently.  But the guest must be designed so that `init` can
be called on a fresh instance at any time and produce a valid starting state.

### What recreation does NOT do

- It does not retry the failed call.
- It does not preserve unlocked state (vault data, tokens).
- It does not preserve WASI file descriptors or in-memory caches.

## Global state management

### Recommended pattern

```rust
struct WasmCell<T>(Mutex<T>);

impl<T> WasmCell<T> {
    const fn new(val: T) -> Self { Self(Mutex::new(val)) }

    fn lock(&self) -> MutexGuard<'_, T> {
        // WASM guests are single-threaded.  Poison only occurs from
        // traps that kill execution without unwinding.  The data is
        // always consistent because there's no concurrent mutation.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

static STATE: WasmCell<Option<GuestState>> = WasmCell::new(None);
```

WASM guests are single-threaded.  The `Mutex` provides interior mutability
for a `static`, not actual thread synchronisation.  Ignoring poison is
correct because there's never a second thread observing inconsistent state.

However, after a trap, the data behind the mutex *may* be inconsistent
(e.g. a field was being written when the trap fired).  This is acceptable
because the host will recreate the entire plugin instance after any trap.
The poisoned-but-recovered mutex in the old instance is never used again.

## Security requirements

1. **Secrets must not appear in error messages or logs.**
   Application error responses (`ok: false`) must not include passwords,
   tokens, or key material in the `error` string.

2. **Zeroize sensitive data.**
   Use `Zeroizing<String>` / `Zeroizing<Vec<u8>>` for passwords, tokens,
   and decryption keys.  Note that after a WASM trap, zeroization of
   in-flight data cannot be guaranteed (destructors don't run).  The host
   mitigates this by destroying the entire plugin instance.

3. **Do not store passwords.**
   The host handles credential persistence (`wasm_cred` module).  The guest
   receives passwords via `UnlockRequest` and must not write them to WASI
   files or Extism variables.

4. **Respect `allowed_hosts`.**
   Only make HTTP requests to hosts declared in your policy sidecar's
   `[network].allowed_hosts` (see
   [WASM policy sidecar](../../wasm-policy-sidecar/)).  The host
   enforces this at the host function level, but the guest should
   also validate URLs defensively.  Prefer exact hostnames over
   wildcards — `*` matches `.` so `*.example.com` matches arbitrary
   subdomain depth (see "Security constraint" above).

## Credential persistence and execution limits

Registration fields are encrypted by the host with Argon2id (64 MiB, three passes,
one lane), a random salt, installation key and provider-bound HKDF. New records
use version 2; version 1 records migrate after successful decryption. Later unlocks
load saved fields only after the guest returns `registration_required`. Wrong
passwords or corrupt files preserve the record and fail authentication. Registration
save failures leave the guest locked. A new PAT/token is an explicit registration,
not a password-only unlock.

Back up `rosec/machine-key` alongside encrypted credential records. Losing the key
or passphrase requires re-registration. Older hosts cannot read version 2 records;
keep a compatible encrypted backup before downgrading.

Creating a machine key for the first time requires the Linux kernel and the
filesystem containing `$XDG_DATA_HOME/rosec` (default `~/.local/share/rosec`) to
support `renameat2` with `RENAME_NOREPLACE`. Reading an existing key does not
require this support.

The shared runtime requires Rust 1.96. Default guest calls retain a 180-second
execution limit for slow KeePass KDFs; callers allow another five seconds. Proton
uses 60/65 seconds and an 8 MiB response cap. Blocking HTTP requests have a
10-second cap within the guest execution deadline. A request timeout returns
the recoverable status `0` described above. Cancellation or execution timeout
invalidates pending calls and the entire authentication generation, including
credential replay. Queue saturation returns `unavailable` without blocking Tokio.
