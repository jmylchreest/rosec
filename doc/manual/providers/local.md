---
type: documentation
title: "Local Vault Provider"
---


The `local` provider stores secrets in an AES-256-CBC encrypted file on disk. It is the only provider with full write support — items can be created, updated, and deleted via the D-Bus Secret Service API or via `libsecret`-compatible applications.

[Provider support](#provider-support) · [Compare providers](../capabilities/#provider-declarations)

## When to use

- Application session tokens and API keys that don't belong in a remote vault
- Machine-specific secrets that shouldn't sync across devices
- Development credentials and test keys
- Any secret you want available offline and under your direct control

## Adding a local vault

```bash
rosec provider add local
```

You will be prompted for a master password. Because the vault file does not yet exist, you must confirm the password before it is created.

To use a custom ID or path:

```bash
rosec provider add local --id work --path ~/vaults/work.vault
```

`rosec provider add local` creates its entry with the path `$XDG_DATA_HOME/rosec/vaults/<id>.vault` (normally `~/.local/share/rosec/vaults/<id>.vault`).

## Attaching an existing vault

If you already have a vault file (e.g. shared via Syncthing or rsync):

```bash
rosec provider attach --path /path/to/file.vault --id shared
rosec provider shared unlock
```

## Config

```toml
[[provider]]
id   = "local"
kind = "local"
path = "local.vault"
```

Specify `path` when configuring the provider by hand. Relative paths resolve under `$XDG_DATA_HOME/rosec/vaults/`.

## Key wrapping

The vault data is encrypted with a randomly-generated vault key. That key is then "wrapped" (encrypted) by one or more unlock passwords. This means:

- Multiple passwords can unlock the same vault (useful for PAM auto-unlock)
- Adding or removing a password only changes the wrapping layer — vault data is never re-encrypted
- Changing the master password does not require re-encrypting any items

```bash
# Add an unlock password (e.g. your PAM login password)
rosec provider local password add --label pam

# List wrapping entries
rosec provider local password list

# Remove a wrapping entry by ID
rosec provider local password remove <entry-id>

# Replace an existing wrapping entry with a new password
rosec provider local password change
```

## PAM auto-unlock

To unlock this vault automatically at login, add a wrapping entry whose password matches your login password:

```bash
rosec provider local password add --label pam
# Enter a current vault password, then enter and confirm your login password.
```

Then configure PAM — see [PAM auto-unlock](../../pam/).

If your login password and vault master password are the same, no extra wrapping entry is needed.

## Write routing

When multiple providers are configured, `rosecd` needs to know which one to use for `CreateItem` calls (e.g. from password managers saving new entries). Set `write_provider` in `config.toml`:

```toml
[service]
write_provider = "local"
```

When `write_provider` is omitted, the daemon uses the first provider in configuration order that advertises the Write capability.

### Secret Service collections

The default setup presents one collection across all providers. To show separate
collections in desktop applications, pick the provider IDs for each view and map
the `default` alias to the collection where applications should save secrets:

```bash
rosec collection set work --provider work_vault --provider company_passwords
rosec collection set personal --provider personal_vault
rosec collection alias default personal
rosec collection alias login personal
rosec collection list
```

`rosec collection set` checks capabilities against the running daemon. A
collection with one writable member uses it for new items. With several writable
members, pass `--write-provider <id>` to choose the destination. A collection with
only read-only members rejects new items. Replacing or deleting an existing item
uses the provider that owns it, so a read-only item stays read-only even in a
collection that accepts new items.

The commands edit your user config. A running `rosecd` applies the changes automatically.
You can also set them directly:

```toml
[[collection]]
id = "work"
providers = ["work_vault", "company_passwords"]

[[collection]]
id = "personal"
providers = ["personal_vault"]
aliases = ["default", "login"]
```

Collection IDs and aliases accept ASCII letters, digits and underscores. The
built-in `all` collection includes every provider, including providers added
later. Its fallback writer is the existing `[service].write_provider`.
Run `rosec collection alias default all` or `rosec collection alias login all`
to point an alias there while keeping your named collections. Clearing an alias
with `rosec collection alias <name>` resets it to its usual behavior.
`default` points to `all`, and `login` follows `default`.
To assign aliases to `all` in TOML, set a top-level list such as
`all_collection_aliases = ["login"]`. The name `all` is reserved for the
built-in collection.
Desktop clients can also move or clear aliases through Secret Service. Use
`rosec collection remove <id>` to remove a named view and its aliases. When
collections come from config includes, the CLI writes the effective collection
list into the main config file.

Providers can belong to multiple collections. Those views share the same item
and provider lock state. Moving a provider between views keeps its existing item paths. With configured
collections, collection searches return items from their members. Service-wide
searches include every provider and keep copies from different providers visible.
The existing `[[provider]].collection` setting still adds an item attribute for
filtering.

Set an optional `label` on a named collection to change its display name
without changing its ID. Use the top-level `all_collection_label` setting for
the built-in collection. Secret Service clients can also rename collections.
Rosec records collection creation and modification times in its state directory.
The modification time tracks the label, provider membership and effective write
destination. Item edits and alias changes have their own lifecycles.

## Cryptography

| Parameter | Value |
|---|---|
| Data encryption | AES-256-CBC |
| Key derivation (unlock) | PBKDF2-HMAC-SHA256, 200,000 iterations for new wrapping entries |
| Key wrapping | PBKDF2-HMAC-SHA256 → AES-256-CBC wrap of vault key |
| MAC | HMAC-SHA256, HKDF-derived key (`salt = b"rosec-vault-mac-v1"`) |
| Vault key | 32 bytes, `rand::rng().fill_bytes()` |
| IV | 16 bytes random per encryption |

The vault file is JSON and stores only ciphertext, HMAC, and the wrapping entries (which contain only the wrapped vault key, KDF parameters, and a label). No plaintext secrets, no master password hash, and no plaintext vault key are ever written to disk.

## Vault file format

The version 2 JSON file contains `version`, `wrapping_entries`, `encrypted_data` and `hmac`. Each wrapping entry records its own KDF parameters. The encrypted data includes its IV. [Vault file and wrapping entry definitions](https://github.com/jmylchreest/rosec/blob/9d0e548fd0f95399003303393949faa32ed9a794/rosec-vault/src/types.rs)

## Removing a vault

```bash
# Remove from config and delete the vault file
rosec provider remove local

# Remove from config but keep the file on disk
rosec provider detach local
```

## Unlock with a USB security key

Install the libfido2 command-line tools and use a physical USB authenticator
that supports CTAP2 `hmac-secret` and has a PIN. Rosec discovers attached keys.
If you have several, choose the device when prompted. For identical models,
you can connect one at a time during enrollment.

With your local vault unlocked, run:

```sh
rosec provider local password add --fido2 --label daily
```

Enter your current vault password. The key prompts for PIN and touch twice:
once to create the credential and once to derive its wrapping secret. The
label defaults to the USB product name. Enroll each spare key separately.

For a provider with an eligible offline cache, substitute its provider ID
for `local`. Enrollment requires online provider authentication. The key
can then unlock a fresh snapshot on this installation. Cache expiry and
revocation still apply. You can keep both a security key and a Linux login
password enrolled. PAM uses the login password.

When an enrolled provider is locked and a key is connected, `rosec unlock`
offers **Password** first. Press Enter for password, or choose a security key
by label. The same choices are available with `rosec unlock --gui`, followed
by a masked PIN prompt and a cancellable touch dialog for a key.

| Command | What it does |
| --- | --- |
| `rosec unlock --password-only` | Skips USB discovery and uses the ordinary password flow. |
| `rosec unlock --fido2` | Tries enrolled keys first, then runs the password flow for providers still locked. |
| `rosec unlock --fido2 local` | Unlocks only the named provider with a security key. |
| `rosec provider local password list` | Shows entry IDs, types and labels. |
| `rosec provider local password remove ENTRY_ID` | Removes the specified enrollment. |

Use `--entry ENTRY_ID` with a named provider to select its wrapping entry.
The optional `--device` selects a physical device for the current invocation.
`--local-only` limits the unlock sweep to local keys and fresh snapshots.
Every unlock mode verifies the running daemon before reading provider status or requesting credentials.
Suspended cache keys appear as `[suspended]` in the password list. You can remove
one by its entry ID after online authentication. Unlock offers only active keys.
The running daemon must match a trusted, root-owned installation. After an
upgrade, restart the user service so it runs the installed binary. Native wrapping-entry removal also requires a matching daemon with
password-pipe support.

**Version compatibility.** A local vault with a security key uses format v5.
Keep a recovery password. Removing the last key restores the format required
by the remaining contents. Removing a key does not create a recovery snapshot
with its retired wrapping entry. Existing snapshots and backups retain the
unlock methods they contained when they were made. The new daemon can read
hardware vaults created by the earlier v4 test build. Before downgrading to a release without security-key
support, remove security-key enrollments from local vaults and provider caches
using the newer daemon.

## Provider support

[Declared capabilities and policy options](../../provider-local/).
