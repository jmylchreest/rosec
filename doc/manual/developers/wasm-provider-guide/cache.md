---
type: documentation
title: "Implement offline caching"
---

## Offline cache

### Overview

The offline cache lets WASM providers serve previously-synced secrets when
the network is unavailable (e.g. after laptop resume, on aircraft, on local
networks).  The guest exports an opaque blob of its state; the host wraps
it in authenticated encryption bound to the machine, password, and provider
ID, then writes it to disk.

The guest owns the **what** (blob contents); the host owns the **how**
(encryption, file management, key derivation, expiry).

### Capability and configuration

Offline caching requires **two gates** to be active:

1. **Guest gate:** The guest declares `Capability::OfflineCache` via its
   `capabilities` export (feature toggle — "I support this").
2. **Host gate:** The per-provider `offline_cache` config is `true`
   for this provider. It defaults to `false` for Bitwarden Secrets Manager and `true` for other kinds.

Both must be true for the host to call `export_cache`, `restore_cache`, or
attempt offline unlock.  If the user sets `offline_cache = false` in the
provider's config, caching is disabled regardless of the guest's capability.

```toml
[[provider]]
id            = "bw1"
kind          = "bitwarden-pm"
offline_cache = false   # disable caching even though the plugin supports it

[provider.options]
email = "user@example.com"
```

Guest capability declaration:

```rust
#[plugin_fn]
pub fn capabilities(_: ()) -> FnResult<Json<CapabilitiesResponse>> {
    Ok(Json(CapabilitiesResponse {
        capabilities: vec![
            "sync".to_string(),
            "offline_cache".to_string(),
        ],
    }))
}
```

Without the capability, the host never calls `export_cache` or
`restore_cache` — even if the config enables caching.

### `export_cache`

Called by the host after a successful `unlock` or `sync` to snapshot the
guest's current in-memory state.

```rust
#[plugin_fn]
pub fn export_cache(_: ()) -> FnResult<Json<ExportCacheResponse>> {
    let guard = STATE.lock();
    let Some(state) = guard.as_ref() else {
        return Ok(Json(ExportCacheResponse {
            ok: false,
            error: Some("not unlocked".to_string()),
            error_kind: Some(ErrorKind::Locked),
            blob_b64: None,
        }));
    };

    // Serialize vault state (the host cannot read this blob).
    let json = serde_json::to_vec(&state.vault)?;
    let encoded = BASE64_STANDARD.encode(&json);

    Ok(Json(ExportCacheResponse {
        ok: true,
        error: None,
        error_kind: None,
        blob_b64: Some(zeroize::Zeroizing::new(encoded)),
    }))
}
```

**Rules:**
- The blob is opaque to the host.  The host encrypts and stores it as-is.
- Prefer a format you can deserialize in `restore_cache` (e.g. JSON, then
  base64-encoded to fit in the string field).
- **Session tokens (refresh tokens, protected keys) MAY be included** in the
  cache blob if your provider supports automatic session recovery.  When
  connectivity returns after an offline unlock, the host triggers a background
  sync.  If the blob contains a valid refresh token, the guest can
  transparently refresh its access token and sync — clearing the `cached`
  flag without requiring a full re-unlock.  If the refresh token has expired
  or been revoked and the remote definitively rejects it, clear the guest session
  and return `AuthFailed` so the user can authenticate again.
  The host's AES-256-CBC + HMAC-SHA256 wrapper (bound to machine key +
  password + provider ID) protects tokens at rest — they are no more
  sensitive than the decrypted vault data already in the blob.
- If the guest is locked or has no data, return `ok: false`.

### `restore_cache`

Called by the host during an offline unlock when readiness probes fail.  The
host decrypts the cache file and passes the original blob back to the guest.

```rust
#[plugin_fn]
pub fn restore_cache(
    Json(req): Json<RestoreCacheRequest>,
) -> FnResult<Json<SimpleResponse>> {
    let json = BASE64_STANDARD.decode(req.blob_b64.as_bytes())
        .map_err(|e| Error::msg(format!("base64 decode: {e}")))?;
    let vault: VaultState = serde_json::from_slice(&json)
        .map_err(|e| Error::msg(format!("deserialize: {e}")))?;

    let mut guard = STATE.lock();
    let state = guard.as_mut()
        .ok_or_else(|| Error::msg("not initialised"))?;
    state.vault = Some(vault);

    Ok(Json(SimpleResponse {
        ok: true,
        error: None,
        error_kind: None,
        two_factor_methods: None,
    }))
}
```

**Rules:**
- The blob is exactly what the guest returned from `export_cache`.  The host
  performs authenticated decryption before passing it -- if the MAC fails
  the host never calls `restore_cache`.
- After `restore_cache`, the guest should be in a state where data-access
  functions (`list_items`, `get_secret_attr`, etc.) work, but network
  operations are not expected to work.
- The guest must **not** make network calls during `restore_cache`.

### Lifecycle

```
Online unlock:
  host: readiness probes pass
  host: call guest unlock(password)
  guest: authenticates, syncs, populates state
  host: call guest export_cache()
  host: encrypt blob → write cache file

Offline unlock:
  host: readiness probes fail
  host: read cache file → decrypt blob
  host: call guest init(config)     [fresh plugin if needed]
  host: call guest restore_cache(blob)
  host: status.cached = true

Sync (online):
  host: call guest sync()
  guest: fetches remote, updates state
  host: call guest export_cache()
  host: encrypt blob → write cache file
  host: status.cached = false       [data confirmed fresh]

Sync (temporary failure):
  host: call guest sync() → error
  host: mark retained data as cached if the provider can still serve it

Sync (authentication rejected):
  guest: clear the rejected session and return AuthFailed

Lock:
  host: call guest lock()
  host: zeroize cache key from memory
  host: status.cached = false, last_cache_write unchanged
```

### Host-side encryption

The host wraps the guest blob with:
- **Key derivation:** `Argon2id(password, secret=machine_key, salt=SHA256("rosec-provider-cache-v2" || provider_id), 64 MiB, 3 passes, 1 lane, len=64)`; cache format v2 invalidates older snapshots, which regenerate after an online unlock
  producing 32 bytes AES key + 32 bytes HMAC key.
- **Encryption:** AES-256-CBC with PKCS7 padding + HMAC-SHA256 (encrypt-then-MAC).
- **File format:** `[version 1B][timestamp 8B BE][IV 16B][ct_len 4B BE][ciphertext...][MAC 32B]`

The guest does not need to know these details -- the blob it exports/imports
is plaintext from the guest's perspective.

### `ProviderStatus` fields

| Field              | Type                  | Meaning                                              |
|--------------------|-----------------------|------------------------------------------------------|
| `cached`           | `bool`                | Data-quality signal: true when data has not been confirmed against the remote (offline unlock, failed sync). |
| `offline_cache`    | `bool`                | Whether offline caching is active for this provider (both `Capability::OfflineCache` declared AND host `offline_cache` config enabled). |
| `last_cache_write` | `Option<SystemTime>`  | When the cache file was last written to disk (None = never). |

The CLI shows `cached` as `"unlocked (cached)"` in `rosec provider list`
and `rosec status` to alert the user that secrets may be stale.
