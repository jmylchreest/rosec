---
type: documentation
title: "Implement guest exports"
---

## Guest function catalogue

| Function               | Input                  | Output                       | External I/O? | Readiness-gated? |
|------------------------|------------------------|------------------------------|---------------|------------------|
| `plugin_manifest`      | *(empty)*              | `PluginManifest`             | No            | No               |
| `init`                 | `InitRequest`          | `InitResponse`               | No            | No               |
| `status`               | *(empty)*              | `StatusResponse`             | No            | No               |
| `unlock`               | `UnlockRequest`        | `SimpleResponse`             | **Yes** [1]   | **Yes**          |
| `lock`                 | *(empty)*              | `SimpleResponse`             | No            | No               |
| `sync`                 | *(empty)*              | `SimpleResponse`             | **Yes**       | **Yes**          |
| `list_items`           | *(empty)*              | `ItemListResponse`           | No            | No               |
| `search`               | `SearchRequest`        | `ItemListResponse`           | No            | No               |
| `get_item_attributes`  | `ItemIdRequest`        | `ItemAttributesResponse`     | No            | No               |
| `get_secret_attr`      | `SecretAttrRequest`    | `SecretAttrResponse`         | No            | No               |
| `list_ssh_keys`        | *(empty)*              | `SshKeyListResponse`         | No            | No               |
| `get_ssh_private_key`  | `SshPrivateKeyRequest` | `SshPrivateKeyResponse`      | No            | No               |
| `check_remote_changed` | `CheckRemoteChangedRequest` | `CheckRemoteChangedResponse` | **Yes**  | **Yes**          |
| `readiness_probes`     | *(empty)*              | `ReadinessProbesResponse`    | No            | No               |
| `registration_info`    | *(empty)*              | `RegistrationInfoResponse`   | No            | No               |
| `auth_fields`          | *(empty)*              | `AuthFieldsResponse`         | No            | No               |
| `attribute_descriptors`| *(empty)*              | `AttributeDescriptorsResponse` | No          | No               |
| `capabilities`         | *(empty)*              | `CapabilitiesResponse`       | No            | No               |
| `export_cache`         | *(empty)*              | `ExportCacheResponse`        | No            | No               |
| `restore_cache`        | `RestoreCacheRequest`  | `SimpleResponse`             | No            | No               |
| `get_notification_config` | *(empty)*           | `NotificationConfigResponse` | **Yes**      | No               |
| `parse_notification`   | `NotificationFrame`    | `NotificationAction`         | No            | No               |

[1] "External I/O" means network calls (HTTP via Extism PDK) *or* file reads
that may block (e.g. gnome-keyring reads `.keyring` files from WASI during
unlock).  The readiness gate protects against both: HTTP probes catch network
outages, TCP probes catch unreachable file servers.

### Call categories

**Metadata (called once during construction, results cached):**
`plugin_manifest`, `init`, `capabilities`, `attribute_descriptors`,
`auth_fields`, `registration_info`, `readiness_probes`.
These run on a fresh plugin before any user interaction.  They must not
perform network I/O.

**Network-facing (readiness-gated):**
`unlock`, `sync`, `check_remote_changed`.
The host evaluates readiness probes *before* calling these.  If probes fail,
the host backs off with exponential delay (500ms initial, 30s cap, 8 attempts)
and returns `ProviderError::Unavailable` without calling the guest.

**Data-access (operate on cached state, not gated):**
`status`, `list_items`, `search`, `get_item_attributes`, `get_secret_attr`,
`list_ssh_keys`, `get_ssh_private_key`.
These read from in-memory state populated by `unlock`/`sync`.  They must not
make network calls or perform file I/O.  If the plugin was recreated after a
trap, the guest is in a locked state and should return an application-level
error (`ok: false`, `error_kind: Locked`).

**Cache (state serialization, not gated):**
`export_cache`, `restore_cache`.
These serialize/deserialize the guest's in-memory state for offline caching.
See the "Offline cache" section below for the full contract.

**Important:** some providers read files during `unlock` (e.g.
`rosec-gnome-keyring` reads `.keyring` files from disk as part of its unlock
flow).  File I/O in `unlock` is acceptable -- it's a network-gated function.
But data-access functions called *after* unlock must operate on the in-memory
cache built during unlock, not re-read files on every call.

**Teardown (never readiness-gated):** `lock` fences queued operations and cancels
active execution. An idle guest receives `lock` before the host discards its instance.
Clear local secrets first. A provider may attempt bounded, best-effort session
revocation, but local lock must succeed without the network. Traps, cancellation
and process termination can prevent remote cleanup.

### Public error explanations

A guest can return `"user_facing_errors": true` in its init response. This
declares that every classified response's optional `error` string is written
for display to the user. Audit all guest error paths before opting in. Use
provider-authored messages and exclude credentials, item data, raw upstream
response bodies, and exception text. The host rejects multiline or control
text and messages over 512 UTF-8 bytes. It cannot detect secrets in prose.

Keep returning the existing `error_kind` for classification and retry behavior.
An omitted declaration keeps legacy error handling. Background sync status
uses a generic category for guests without reviewed messages.

## Capabilities reference

Every WASM provider exports a `capabilities` function that returns a list of
string identifiers.  These map to `Capability` enum variants in the host and
control which optional guest functions the host will call.

```rust
#[plugin_fn]
pub fn capabilities(_: ()) -> FnResult<Json<CapabilitiesResponse>> {
    Ok(Json(CapabilitiesResponse {
        capabilities: vec![
            "sync".to_string(),
            "ssh".to_string(),
            "offline_cache".to_string(),
            "notifications".to_string(),
        ],
    }))
}
```

The host parses these strings case-insensitively (both `"sync"` and `"Sync"`
are accepted).  Unknown strings are silently ignored.

If a capability is **not** declared, the host never calls the associated guest
functions — they can be omitted from the guest entirely.  Calling an optional
trait method without the capability returns `ProviderError::NotSupported`.

### `sync`

**String:** `"sync"` | **CLI code:** `S`

Declares that the provider can synchronise with a remote data source.  Enables
`rosec sync` and the `-s` flag on `rosec search`.

**Required guest functions:**

| Function | Input | Output | Purpose |
|---|---|---|---|
| `sync` | *(empty)* | `SimpleResponse` | Fetch the latest state from the remote and update the guest's in-memory cache. Network-facing; readiness-gated. |
| `check_remote_changed` | `CheckRemoteChangedRequest` | `CheckRemoteChangedResponse` | Lightweight check whether the remote has new data since the last sync (e.g. compare a revision counter or ETag). Returns `changed: true/false`. Network-facing; readiness-gated. |

**Behaviour:** The host calls `sync` on a configurable interval
(`refresh_interval_secs`) and after each successful unlock.
`check_remote_changed` is called before `sync` as an optimisation — if it
returns `false`, the full sync is skipped.

### `write`

**String:** `"write"` | **CLI code:** `W`

Declares that the provider supports creating, updating, and deleting items.
Required for `rosec item add`, `rosec item edit`, `rosec item import`,
`rosec item delete`, and the D-Bus `CreateItem`/`Delete` methods.

**Required guest functions:**

| Function | Input | Output | Purpose |
|---|---|---|---|
| `create_item` | `CreateItemRequest` | `CreateItemResponse` | Create a new item (or replace an existing one if `replace` is true). Returns the new item ID. |
| `update_item` | `UpdateItemRequest` | `SimpleResponse` | Update an existing item's label, attributes, or secret values. |
| `delete_item` | `DeleteItemRequest` | `SimpleResponse` | Permanently delete an item by ID. |

**Behaviour:** Without this capability, the provider is read-only.  The D-Bus
`CreateItem` call will route to another provider if the target collection maps
to a provider without write capability.

### `ssh`

**String:** `"ssh"` | **CLI code:** `s`

Declares that the provider exposes SSH keys to the built-in SSH agent.  Keys
are loaded automatically when the provider is unlocked and removed when locked.

**Required guest functions:**

| Function | Input | Output | Purpose |
|---|---|---|---|
| `list_ssh_keys` | *(empty)* | `SshKeyListResponse` | Return metadata for all SSH keys the provider can serve: item ID, item name, public key, fingerprint, `ssh_host` patterns, `ssh_user`, and `require_confirm` flag. |
| `get_ssh_private_key` | `SshPrivateKeyRequest` | `SshPrivateKeyResponse` | Return the PEM-encoded private key for a specific item. Called once per key during agent reload. |

**Behaviour:** After unlock and after each sync, the host calls
`list_ssh_keys` then `get_ssh_private_key` for each returned entry.  Keys are
parsed, loaded into the in-memory key store, and made available via the SSH
agent socket and FUSE filesystem.  Each key's metadata controls config snippet
generation (`ssh_host`, `ssh_user`) and signing confirmation (`require_confirm`).

### `key_wrapping`

**String:** `"key_wrapping"` | **CLI code:** `K`

Declares that the provider supports key wrapping — multiple passwords can
unlock the same vault.  Enables `rosec provider <id> password add`,
`remove-password`, and `list-passwords`.

**Required guest functions:**

| Function | Input | Output | Purpose |
|---|---|---|---|
| `add_password` | `AddPasswordRequest` | `AddPasswordResponse` | Add a new wrapping entry (password + optional label) that can unlock the vault. Returns the entry ID. |
| `remove_password` | `RemovePasswordRequest` | `SimpleResponse` | Remove a wrapping entry by ID. |
| `list_passwords` | *(empty)* | `ListPasswordsResponse` | List all wrapping entries (ID + optional label). Does not expose key material. |

**Behaviour:** Key wrapping is primarily used by local vaults to support PAM
auto-unlock when the login password differs from the master password.  Each
wrapping entry encrypts the same vault key with a different password-derived
wrapping key, so adding/removing passwords does not require re-encrypting data.

### `password_change`

**String:** `"password_change"` | **CLI code:** `P`

Declares that the provider supports changing the unlock password via
`rosec provider change-password`.

**Required guest functions:**

| Function | Input | Output | Purpose |
|---|---|---|---|
| `change_password` | `ChangePasswordRequest` | `SimpleResponse` | Change the primary unlock password. The guest receives both the old and new passwords, verifies the old one, and re-wraps the vault key. |

**Behaviour:** This is separate from key wrapping.  `change_password` replaces
the password for an existing wrapping entry (typically the primary one), while
`add_password`/`remove_password` manage additional entries.

### `offline_cache`

**String:** `"offline_cache"` | **CLI code:** `C`

Declares that the provider supports offline cache export/restore.  Previously
synced data is available after reboot or without network access.

**Required guest functions:**

| Function | Input | Output | Purpose |
|---|---|---|---|
| `export_cache` | *(empty)* | `ExportCacheResponse` | Serialize the guest's current in-memory state into an opaque blob. Called after successful unlock and sync. |
| `restore_cache` | `RestoreCacheRequest` | `SimpleResponse` | Deserialize a previously exported blob back into the guest's state. Called during offline unlock when readiness probes fail. |

**Behaviour:** Requires **both** the guest capability **and** the host-side
`offline_cache = true` config (default).  The host wraps the blob in
AES-256-CBC + HMAC-SHA256 encryption bound to the machine key, password, and
provider ID.  See the [Offline cache](../cache/#offline-cache) section above for the
full lifecycle and encryption details.

### `notifications`

**String:** `"notifications"` | **CLI code:** `N`

Declares that the provider supports real-time push notifications via a
WebSocket connection managed by the host.  Enables immediate sync when the
remote vault changes, rather than waiting for the polling interval.

**Required guest functions:**

| Function | Input | Output | Purpose |
|---|---|---|---|
| `get_notification_config` | *(empty)* | `NotificationConfigResponse` | Return a `WebSocketSubscription` containing the full WebSocket URL (including auth tokens), optional HTTP headers for the upgrade request, and an optional handshake message to send after connect. The guest performs any negotiate steps (e.g. SignalR negotiate) internally via HTTP before returning. |
| `parse_notification` | `NotificationFrame` | `NotificationAction` | Classify a received WebSocket text frame. Returns `action: "sync"` (trigger a sync), `action: "lock"` (lock the provider), or `action: "ignore"` (ping, ack, unknown frame). |

**Behaviour:** After a successful online unlock, the host calls
`get_notification_config` and establishes a persistent WebSocket connection.
Each received text frame is passed to `parse_notification`.  On disconnect,
the host reconnects with exponential backoff, calling
`get_notification_config` again to get a fresh URL/token.  The host handles
all connection lifecycle — the guest only provides the URL and frame parsing.

### Capability string reference

See the [generated capability reference](../../../providers/#capability-reference) for names and CLI codes in this edition.

### Separate provider authentication cache

Authentication state and offline vault state have separate interfaces and stores.
`UnlockRequest.auth_state_b64` is an optional, sensitive, base64-encoded auth-only
record. It must never contain vault items, notes, passwords or vault decryption
keys. The host does not read or decrypt the offline vault cache on this path.
The existing `export_cache` / `restore_cache` interface and vault-cache format
remain unchanged.

Guests opt in using two optional no-input exports:

| Export | Response | Contract |
| --- | --- | --- |
| `auth_cache_policy` | `AuthCachePolicy { max_age_secs }` | Zero disables persistence and requests deletion; the host caps positive durations at 30 days. |
| `export_auth_state` | `ExportAuthStateResponse { state_b64, expires_at_epoch_secs }` | Auth-only state with an absolute expiry; `state_b64: null` requests deletion. |

Both exports must exist to enable this interface. Older guests receive no auth
state. Provider-specific options such as Bitwarden's `two_factor_remember_days`
are interpreted exclusively by the guest. This store is independent of
`offline_cache` and the `OfflineCache` capability.

The host uses a separate `rosec/auth-cache/<provider-id>.bin` file and a distinct
Argon2id key-derivation domain (`rosec-provider-auth-v1`), bound to the password,
machine key and provider ID. It reuses the existing encrypt-then-MAC envelope,
atomic replacement and `0600` permissions. Auth files are bounded to 24 KiB, with
a 16 KiB limit on the encoded guest payload. Absolute expiry and policy age are
checked before passing a credential to the guest; malformed, tampered or
undecryptable records supply no credential and normal online login can proceed.
There is no migration that reads a vault cache to recover an auth token.

After online unlock, the host calls `export_auth_state` even when the guest
returns a 2FA challenge. A successful login may save a new record. A failed login
may only delete an existing record if it was authenticated with the supplied
password; it cannot replace it or erase it following a failed decryption. This
persists rejected-token removal without letting a mistyped password destroy a
valid record. Storage failures are surfaced rather than silently retaining a
rejected credential. Disabled policies and provider removal delete only the auth
record, leaving vault retention rules unchanged.

The Bitwarden PM payload contains only `token`, `issued_at`, `email`,
`identity_url` and `device_id`. It rejects unknown fields and validates scope and
age before reuse. Neither token rotation nor reuse extends the issuance time.
Receiving auth state is not proof of online authentication: the guest must still
perform online login and password-based vault-key decryption. Sensitive request,
response and decoded buffers are zeroized and excluded from debug output.
