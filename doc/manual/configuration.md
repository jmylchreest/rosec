---
type: documentation
title: "rosec \u2014 Configuration Reference"
---

[Configuration fields](../config/)


Config file: `$XDG_CONFIG_HOME/rosec/config.toml` (default: `~/.config/rosec/config.toml`)

## Include user configuration fragments

The main config can explicitly include other TOML files:

```toml
# ~/.config/rosec/config.toml (include must be at the top level)
include = ["packaged-trust.toml", "personal-settings.toml"]
```

No system configuration or fragment directory is loaded automatically. The CLI
and daemon use the same loader, including when you select a file with `--config`.
Absolute paths are accepted. Relative paths are resolved against the directory
of the file containing the include, not the process's working directory. For a
symlinked config, this is the directory of the symlink. Symlinks into the Nix
store are supported. Paths are literal: no glob, environment or `~` expansion.

Includes are processed in list order, then the containing file is applied last.
Nested tables merge, and later scalar values and arrays replace earlier ones.
There is one exception: nonempty `service.wasm_trusted_key` lists append, so
independent signing keys can coexist. Set `wasm_trusted_key = []` explicitly to
clear all additional keys inherited so far. Embedded release keys are unaffected.
Key names are labels, not identifiers for replacing entries; restricting an
inherited key requires clearing the list and specifying the desired keys again.

Missing includes, invalid TOML or configuration values, and include cycles are
errors. Includes are limited to 16 levels, 128 file reads, and 1 MiB per file.
A missing main config still uses defaults. Each fragment must be valid on its
own; split settings across tables, not partial provider or trusted-key entries.

`rosec config show` prints the main file. Use `rosec config show --show-defaults`
to inspect the merged config with defaults, or `rosec config get` for a supported
individual setting. Config editing commands write only the main file and
preserve its include list. Edit packaged fragments through their owner, such as
Home Manager. Keep provider entries in the main file when managing them through
the CLI: a main-file `[[provider]]` array replaces an included provider array.

The daemon watches included files as well as the main file. Invalid edits keep
the running configuration intact. **Restart rosecd after changing trusted keys,
`wasm_verify`, or `wasm_prefer`.** Those changes are not applied to already loaded
plugins; the daemon keeps its running configuration until restarted.

### Home Manager and packaged signing keys

Home Manager can own a public-key fragment while the main config stays writable:

```nix
xdg.configFile."rosec/packaged-trust.toml".text = ''
  [[service.wasm_trusted_key]]
  name = "my-provider-builds"
  key = "RWQ..." # Replace with the signing public key's second line.
  kinds = ["bitwarden-pm"]
'';
```

Add `include = ["packaged-trust.toml"]` to the user's main config once. Home
Manager links its generated file into the user's config directory; enabling
that configuration is the user's decision to trust the signer. Merely installing
a package does not add a trust anchor. A module can instead generate the entire
main config, but CLI edits to an immutable generated file are not supported.

Only public keys belong in these generated files. Keep private signing keys and
credentials out of Nix expressions and store outputs. The package builder still
needs to sign its rebuilt WASM together with the policy sidecar and install the
complete bundle. Includes do not sign providers or change provider search paths.
See [Packaging, signing, and distribution](../developers/wasm-provider-guide/signing/).

## Editing from the CLI

Read or change individual settings without opening the file — the daemon
hot-reloads on `set`:

```bash
rosec config show --show-defaults                 # print the merged config
rosec config get autolock.idle_timeout_minutes    # read one dotted key
rosec config set service.refresh_interval_secs 120
```

The reference below documents every key.

---

## `[service]`

Controls vault caching and deduplication behaviour.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `dedup_strategy` | string | `"newest"` | How to resolve duplicate items across providers. See [Deduplication](#deduplication). |
| `dedup_time_fallback` | string | `"created"` | Timestamp field used when `dedup_strategy = "newest"`. `"created"` or `"none"`. |
| `refresh_interval_secs` | integer | `60` | Seconds between periodic sync attempts for unlocked providers with the Sync capability. Values below five, including zero, use a five-second interval. |
| `ssh_fuse` | bool | `true` | Mount the SSH FUSE filesystem at `$XDG_RUNTIME_DIR/rosec/ssh/`. Set to `false` to disable. See [ssh-agent.md](../ssh-agent/). |
| `totp_fuse` | bool | `true` | Mount the TOTP FUSE filesystem at `$XDG_RUNTIME_DIR/rosec/totp/`. Set to `false` to disable. |
| `fido2` | bool | `false` | Serve stored passkeys to browsers as a virtual security key. Requires the `rosec-uhid` broker; off by default. See [FIDO2 passkeys](../fido2-passkeys/). |
| `wasm_prefer` | string | `"user"` | Which copy wins when a WASM provider kind exists in both the system and user provider directories: `"user"`, `"system"`, or `"newest"`. |
| `wasm_verify` | string | `"required"` | Provider authenticity verification: `"required"` (signature or embedded package hashes) or `"disabled"` (local plugin development only). |
| `wasm_trusted_key` | array of tables | `[]` | Additional trust anchors for WASM plugin signatures. See [Trusted plugin signing keys](#trusted-plugin-signing-keys). |

Inventory metadata refreshes when confirmed changes are published. A separate
60-second reconciliation discovers missed notifications and changes from providers
without notifications. This reconciliation reads provider state; it does not
itself request a remote vault sync. Remote sync scheduling continues to use
`refresh_interval_secs`. Successful unlocks and syncs also refresh the inventory.

### Trusted plugin signing keys

The default verification policy accepts a bundle signed by an embedded Rosec release key, or a packaged WASM module and policy that match hashes and paths embedded in the daemon build. To trust another signer, add its minisign public key and optionally restrict the provider kinds it can sign.

```toml
[[service.wasm_trusted_key]]
key   = "RWQ..."          # base64 minisign public key (second line of the .pub file)
name  = "acme-corp"       # label shown in logs and `rosec provider validate`
kinds = ["acme-vault"]    # optional: kinds this key may vouch for (empty = any)
```

Scoping `kinds` limits the blast radius of the extended trust: the key is only
consulted for plugins whose signed policy declares one of the listed kinds.
rosecd logs a `warn!` at startup whenever a plugin loads on the strength of a
user-trusted key rather than a release key, and
`rosec provider validate <kind>` shows the same provenance.

### Deduplication

Rosec groups items across providers when their labels and public attributes match. It ignores attributes with the `rosec:` and `xdg:` prefixes for this comparison. The strategy selects one item from each group.

| Value | Behaviour |
|-------|-----------|
| `"newest"` | Keep the item with the most recent modification time. Falls back to `dedup_time_fallback` if modification time is unavailable. |
| `"priority"` | Keep the item from the provider listed first in `config.toml`. |

To inspect the underlying copies, run `rosec search --no-dedup --provider <id> key=value` for each provider. This command includes the secret in its output.

---

## `[autolock]`

Controls when the daemon locks providers automatically. These are **global
defaults** — individual providers can override any field via
`[provider.autolock]` (see below).

The defaults mirror KWallet/GNOME Keyring behaviour: providers stay unlocked for
the session duration and lock only on logout.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `on_logout` | bool | `true` | Lock when the user session ends (logind `SessionRemoved`). |
| `on_session_lock` | bool | `false` | Lock when the screen is locked (logind `Lock` signal). |
| `idle_timeout_minutes` | integer or omitted | _(none)_ | Lock after this many minutes of D-Bus inactivity. Omit or set to `0` to disable. |
| `max_unlocked_minutes` | integer or omitted | _(none)_ | Hard upper limit on how long a provider stays unlocked. Omit or set to `0` to disable. |

> **Note:** `PrepareForSleep` (suspend/hibernate) always locks all providers
> regardless of config — this is not configurable.

---

## `[prompt]`

Controls the unlock prompt shown when a secret is requested and the vault is locked.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `backend` | string | `"builtin"` | `"builtin"` uses the bundled `rosec-prompt` GUI. Any other value is treated as a path to an external prompter binary. |
| `args` | array of strings | `[]` | Arguments passed to an external prompter. Supports template placeholders. |

### External prompter

When `backend` is a binary path, rosec spawns it as a subprocess, passes the
prompt request via stdin as JSON, and reads the response from stdout.

Current built-in callers request a private Unix socket on file descriptor 3.
They also pipe stdout so older caller and prompt versions can exchange a
response during a rolling upgrade. The caller prefers a socket response and
falls back to the stdout pipe when the other binary does not support the
private descriptor. A prompt only uses stdout when no private transport was
requested and stdout is a pipe; it refuses to write prompt responses to a
terminal. The binaries do not need to be upgraded together.

Template placeholders in `args`:

| Placeholder | Value |
|-------------|-------|
| `{{title}}` | Prompt window title |
| `{{message}}` | Human-readable description |
| `{{hint}}` | Short context hint (e.g. provider name) |
| `{{backend}}` | Provider ID (template variable name kept for back-compat with custom prompters) |

Example:

```toml
[prompt]
backend = "/usr/bin/my-prompter"
args = [
  "--title={{title}}",
  "--message={{message}}",
  "--hint=Backend: {{backend}}",
]
```

### `[prompt.theme]`

Theming for the built-in `rosec-prompt` GUI. All color values accept `#RRGGBBAA`
or `#RRGGBB` hex format (alpha defaults to `ff` if omitted).

| Field | Short alias(es) | Default | Description |
|-------|-----------------|---------|-------------|
| `background` | `bg` | `#1e1e2eff` | Window background |
| `foreground` | `fg` | `#cdd6f4ff` | Primary text |
| `label_color` | `lc` | `#a6adc8ff` | Secondary / hint text |
| `accent_color` | `ac` | `#7aa2f7ff` | Accent color (focus rings, highlights) |
| `input_background` | `ibg` | `#181825ff` | Password field background |
| `input_text` | `it` | `#cdd6f4ff` | Password field text |
| `border_color` | `bd`, `bdr` | `#89b4faff` | Window border |
| `border_width` | `bw` | `2` | Border width in pixels |
| `font_family` | `font` | `"monospace"` | Font family name |
| `font_size` | `size` | `14` | Font size in pixels |
| `window_radius` | `wr` | `8` | Window corner radius in logical pixels, clamped to `0`–`64` |
| `control_radius` | `cr` | `6` | Input, button, and control corner radius in logical pixels, clamped to `0`–`64` |
| `confirm_background` | `ybg` | _(accent)_ | Unlock button background (empty = use accent) |
| `confirm_text` | `yt` | _(foreground)_ | Unlock button text (empty = use foreground) |
| `cancel_background` | `nbg` | _(accent)_ | Cancel button background (empty = use accent) |
| `cancel_text` | `nt` | _(foreground)_ | Cancel button text (empty = use foreground) |

Example (Catppuccin Mocha palette):

```toml
[prompt.theme]
bg   = "#1e1e2ecc"
fg   = "#cdd6f4ff"
lc   = "#a6adc8ff"
ac   = "#7aa2f7ff"
ibg  = "#181825ff"
it   = "#cdd6f4ff"
bd   = "#89b4faff"
bw   = 2
font = "monospace"
size = 14
window_radius = 8
control_radius = 6
```

---

## `[[provider]]`

Each `[[provider]]` section registers one secrets source. Multiple providers can
be listed; items are deduplicated across them (see [Deduplication](#deduplication)).

| Key | Type | Required | Description |
|-----|------|----------|-------------|
| `id` | string | yes | Unique identifier for this provider. Used in D-Bus paths and CLI commands. |
| `kind` | string | yes | Provider type. Use a kind reported by `rosec provider kinds`. See the [provider catalog](../providers/). |
| `path` | string | sometimes | Path to the on-disk file backing this provider. Required for `local` (vault file) and `keepassxc-file` (kdbx file). `~/` is expanded to `$HOME`. |
| `collection` | string | no | Stamp a `collection` attribute onto every item from this provider. Useful for grouping in multi-provider setups. |
| `return_attr` | array of strings | no | Ordered list of glob patterns selecting which sensitive attribute to return via `GetSecret`. First match wins. Default: `["password", "number", "private_key", "notes"]`. |
| `match_attr` | array of strings | no | Glob patterns controlling which attributes participate in `SearchItems` filtering. Reserved for future use. |
| `tls_mode` | string | no | TLS certificate verification for plugin HTTP requests. `"bundled"` (default): Mozilla root certs only. `"system"`: use the OS trust store (for self-signed / private CA certs). |
| `tls_mode_probe` | string | no | TLS certificate verification for readiness probes. Inherits from `tls_mode` if not set. `"disabled"`: skip TLS verification. `"system"`: OS trust store. `"bundled"`: Mozilla root certs. |
| `offline_cache` | bool | no | Enable encrypted offline cache export/restore for providers that declare the `OfflineCache` capability. Default: `true`, except for `bitwarden-sm` where it is `false`. |
| `wasm_memory_limit_mib` | integer | no | WASM linear-memory budget for this provider instance in whole MiB. Overrides the packaged policy. The fallback is 256 MiB. Set this under `[[provider]]`. |
| `unlock_timeout_secs` | integer | no | Maximum seconds to wait for this provider's unlock (readiness probes + authentication) during the parallel multi-provider unlock flow. If exceeded, the attempt is cancelled without blocking other providers. Default: `30`. |

### `[provider.cache]` — Offline vault freshness

`max_age_days` sets how long this provider may restore a vault snapshot offline.
It defaults to 10 whole days. Set it to `0` to disable the local age check.
Age starts at the last successful online unlock or sync that confirmed the
snapshot, even when the contents stayed the same. Existing snapshots use their
authenticated write time. Failed syncs and offline reads leave that time intact.

```toml
[[provider]]
id = "work"
kind = "bitwarden-pm"

[provider.options]
email = "user@example.com"

[provider.cache]
max_age_days = 3
```

`offline_cache = false` on the provider disables vault cache export and restore
for every age setting. For a managed Bitwarden Password Manager, Secrets Manager, or Proton Pass
snapshot, it also deletes the snapshot and revokes the enrolled Linux login
password. After re-enabling caching, authenticate online to create a fresh
snapshot and enroll the Linux password again. Refresh tokens and remembered two-factor authentication
have independent expiration policies.

If a cache revocation encounters an enrollment storage outage during startup,
rosecd keeps the affected provider unavailable and serves the other vaults.
It retries cleanup after storage recovers, including after a daemon restart.
If the plugin policy or managed device identity was also unavailable, restore
it and keep the original account configured with `offline_cache = false` until
the pending revocation clears for that account. You can then re-enable caching.
If you later return to a different managed device under that declaration,
apply the same disable once for that device. If neither the regular enrollment
store nor its independent recovery journal under the rosec data directory can
record a pending disable, rosecd reports a startup error. Restore access to
the data directory before starting with that configuration. When the current
disable is already durable but its earlier recovery record cannot be read,
rosecd keeps the managed providers unavailable and continues serving local
vaults.

### `[provider.autolock]` — Per-provider autolock overrides

Each provider can have its own `[provider.autolock]` sub-table. Fields not
specified inherit from the global `[autolock]` section. This lets you, for
example, keep a work provider locked more aggressively while leaving your
personal provider unlocked for the session.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `on_logout` | bool | _(inherit)_ | Override the global `on_logout` for this provider. |
| `on_session_lock` | bool | _(inherit)_ | Override the global `on_session_lock` for this provider. |
| `idle_timeout_minutes` | integer | _(inherit)_ | Override the global idle timeout. `0` explicitly disables. |
| `max_unlocked_minutes` | integer | _(inherit)_ | Override the global max-unlocked timeout. `0` explicitly disables. |

Example:

```toml
[[provider]]
id   = "work"
kind = "bitwarden-pm"

[provider.options]
email = "work@example.com"

[provider.autolock]
idle_timeout_minutes = 5
on_session_lock      = true
```

### Local vault (`kind = "local"`)

Set `path` directly in the `[[provider]]` table when writing a local vault configuration by hand. The command `rosec provider add local --id local` fills in `$XDG_DATA_HOME/rosec/vaults/local.vault` (by default `~/.local/share/rosec/vaults/local.vault`). See [Local vault](../providers/local/).

### `[provider.options]` — Bitwarden Personal Vault (`kind = "bitwarden-pm"`)

| Key | Required | Description |
|-----|----------|-------------|
| `email` | yes | Bitwarden account email address. |
| `base_url` | no | Server URL. Omit for official US cloud (`https://vault.bitwarden.com`). Set to your Vaultwarden instance for self-hosted. |

### `[provider.options]` — Bitwarden Secrets Manager (`kind = "bitwarden-sm"`)

Install the Bitwarden Secrets Manager provider plugin. Enter the machine account access token when Rosec prompts during initial registration. Keep the token out of `config.toml`.

| Key | Required | Description |
|-----|----------|-------------|
| `organization_id` | yes | Organization UUID. |
| `region` | no | Bitwarden cloud region (`us` or `eu`). |
| `server_url` | no | Self-hosted server URL. |
| `device_id` | no | Override the device identifier. |

### `[provider.options]` — Proton Pass (`kind = "protonpass"`) *— experimental*

Read-only access to Proton Pass through its API. No provider-specific options
are required. Register a personal access token and local unlock passphrase
through `rosec provider <id> unlock`; credentials do not belong in TOML.
See [Proton Pass](../providers/protonpass/) for token setup and supported items.

### `[provider.options]` — GNOME Keyring (`kind = "gnome-keyring"`)

Read-only access to existing `~/.local/share/keyrings/*.keyring` files. No required options; the plugin scans the standard keyring directory at unlock time.

### `[provider.options]` — KeePassXC file (`kind = "keepassxc-file"`) *— experimental*

Reads a KeePassXC `.kdbx` (KDBX 4) directly from disk. Read-only. See [providers/keepassxc-file.md](../providers/keepassxc-file/) for a full setup guide including TOTP and SSH key conventions.

| Key | Required | Description |
|-----|----------|-------------|
| `path` | yes | Absolute or `~/`-prefixed path to the `.kdbx` database. |
| `key_file` | no | Path to a key file used as a second factor. When set, master password becomes optional (KeePassXC permits key-file-only authentication). |

---

## Legacy `[[vault]]` and `[[backend]]` sections

Earlier rosec releases used `[[vault]]` for local encrypted vaults and `[[backend]]` for remote sources. These names are **no longer recognised** — the only section the daemon parses is `[[provider]]`. If you have an old configuration, replace `[[backend]]` with `[[provider]]`, `[[vault]]` with `[[provider]] kind = "local"`, and rename `type = ` to `kind = `.

---

## Full example

```toml
[service]
dedup_strategy        = "newest"
dedup_time_fallback   = "created"
refresh_interval_secs = 60
ssh_fuse              = true
totp_fuse             = true
fido2                 = false


# Global defaults — providers stay unlocked for the session, lock on logout.
[autolock]
on_logout             = true
on_session_lock       = false
# idle_timeout_minutes  = 15   # uncomment to enable
# max_unlocked_minutes  = 240  # uncomment to enable

[prompt]
backend = "builtin"

[prompt.theme]
bg   = "#1e1e2ecc"
fg   = "#cdd6f4ff"
lc   = "#a6adc8ff"
ac   = "#7aa2f7ff"
ibg  = "#181825ff"
it   = "#cdd6f4ff"
bd   = "#89b4faff"
bw   = 2
font = "monospace"
size = 14
window_radius = 8
control_radius = 6

# Local encrypted vault — fully writable, offline-only.
[[provider]]
id   = "local"
kind = "local"
path = "~/.local/share/rosec/vaults/local.vault"

# Personal Bitwarden vault — uses global autolock defaults.
[[provider]]
id   = "personal"
kind = "bitwarden-pm"

[provider.options]
email    = "user@example.com"
# base_url = "https://your-vaultwarden.example.com"

# Work Secrets Manager organization (requires the bitwarden-sm plugin).
# Stricter autolock: 5-minute idle, lock on screen lock.
[[provider]]
id         = "work-sm"
kind       = "bitwarden-sm"
collection = "work"

[provider.options]
organization_id = "00000000-0000-0000-0000-000000000000"

[provider.autolock]
idle_timeout_minutes = 5
on_session_lock      = true

# KeePassXC kdbx (read-only, experimental).
[[provider]]
id   = "kp-personal"
kind = "keepassxc-file"
path = "~/Passwords.kdbx"

[provider.options]
# key_file = "~/Passwords.keyx"
```
