---
type: documentation
title: "WASM Provider Guide"
---

[Guest protocol types](../../protocol/)



This guide is for **plugin authors** writing a new WASM-based rosec provider, or anyone curious about the boundary between the daemon and its sandboxed plugins. End-users setting up an existing provider should look in [Providers](../../providers/capabilities/) instead.

The contract below is what `rosec-wasm` (the host) expects of your `*.wasm` guest. The repository includes five guest implementations: `rosec-bitwarden-pm`, `rosec-bitwarden-sm`, `rosec-gnome-keyring`, `rosec-keepassxc-file` and `rosec-protonpass`.

## Architecture overview

```
rosec-wasm (host)                     your-plugin.wasm (guest)
 WasmProvider                          #[plugin_fn] exports
  |                                      |
  |-- Plugin::call("func", json) ------->|  guest function runs
  |<-- json bytes / error ---------------|
  |                                      |
  |  readiness probes (native HTTP/TCP)  |  (not involved)
  |  plugin recreation after traps       |  (not involved)
```

The host manages the Extism `Plugin` instance.  Guest functions receive JSON
input and return JSON output through Extism byte buffers.  The guest runs on
`wasm32-wasip1` with Extism PDK.

## Checklist for new providers

- [ ] All `#[plugin_fn]` exports return `Ok(Json(...))` for application errors
- [ ] No `.unwrap()` or `.expect()` on fallible operations in production paths
- [ ] All file I/O errors handled with `match`/`?`, never `.unwrap()`
- [ ] `init` is idempotent and can be called on a fresh instance at any time
- [ ] During unlock and sync, perform network and file reads in the readiness-gated functions (`unlock`, `sync`, `check_remote_changed`)
- [ ] `readiness_probes` declared for all external endpoints the plugin contacts
      (HTTP for API servers, TCP for file servers on network mounts)
- [ ] `lock` clears local secrets even when offline. Any remote session revocation is bounded and best-effort
- [ ] `status` reads only in-memory state, never performs external I/O
- [ ] Data-access functions (`list_items`, `search`, `get_item_attributes`,
      `get_secret_attr`, etc.) read from in-memory cache only -- no file
      re-reads, no network calls
- [ ] Sensitive data wrapped in `Zeroizing<T>`
- [ ] No passwords or tokens in error messages or logs
- [ ] If using WASI file I/O on storage that could be network-mounted
      (e.g. home directories), TCP probe declared for the file server
- [ ] If supporting offline cache: `capabilities` includes `"offline_cache"`,
      `export_cache` serializes in-memory state (optionally including session
      tokens for automatic recovery), `restore_cache` deserializes it and
      makes data-access functions work
- [ ] `*.wasm.policy.toml` sidecar written, declaring every host you contact
      and every path you touch (see [Packaging](signing/#packaging-signing-and-distribution))
- [ ] Bundle signed with `rosec-package-wasm sign` and checked with
      `rosec provider validate --wasm` before distribution
