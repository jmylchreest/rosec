# Local Vault Provider

The `local` provider stores secrets in an authenticated encrypted vault file on disk. New vaults use AES-256-GCM; existing v2/v3 vaults remain readable in their original format and move to v4 only through an explicit migration. It is the only provider with full write support — items can be created, updated, and deleted via the D-Bus Secret Service API or via `libsecret`-compatible applications.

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

The default path is `~/.local/share/rosec/providers/<id>.vault`.

## Attaching an existing vault

If you already have a vault file (e.g. shared via Syncthing or rsync):

```bash
rosec provider attach --path /path/to/file.vault --id shared
rosec provider auth shared
```

## Config

```toml
[[provider]]
id   = "local"
kind = "local"

[provider.options]
path = "~/.local/share/rosec/providers/local.vault"
```

`path` defaults to `~/.local/share/rosec/providers/<id>.vault` if omitted.

## Key wrapping

The vault data is encrypted with a randomly-generated vault key. That key is then "wrapped" (encrypted) by one or more unlock passwords. This means:

- Multiple passwords can unlock the same vault (useful for PAM auto-unlock)
- Adding or removing a password only changes the wrapping layer — vault data is never re-encrypted
- Changing the master password does not require re-encrypting any items

```bash
# Add an unlock password (e.g. your PAM login password)
rosec provider add-password local --label pam

# List wrapping entries
rosec provider list-passwords local

# Remove a wrapping entry by ID
rosec provider remove-password local <entry-id>

# Replace an existing wrapping entry with a new password
rosec provider change-password local
```

## PAM auto-unlock

To unlock this vault automatically at login, add a wrapping entry whose password matches your login password:

```bash
rosec provider add-password local --label pam
# Enter your LOGIN password (not the vault master password)
```

Then configure PAM — see [PAM auto-unlock](../pam.md).

If your login password and vault master password are the same, no extra wrapping entry is needed.

## Write routing

When multiple providers are configured, `rosecd` needs to know which one to use for `CreateItem` calls (e.g. from password managers saving new entries). Set `write_provider` in `config.toml`:

```toml
[service]
write_provider = "local"
```

If a provider with id `"local"` exists and `write_provider` is not set, it is used automatically.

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
| Data encryption (v4) | AES-256-GCM; stored as nonce \|\| ciphertext \|\| tag, with version-bound associated data |
| Key derivation for new password slots | Argon2id, 19 456 KiB, 2 passes, 1 lane; parameters and per-slot salt are stored. Input limits cap one slot at 65 536 KiB |
| Key wrapping for new password slots | Argon2id → AES-256-GCM |
| Legacy compatibility | v2/v3 data and PBKDF2-SHA256 + AES-256-CBC/HMAC password slots remain readable |
| Vault key | 32 bytes, `rand::rng().fill_bytes()` |
| GCM nonce | 12 random bytes per encryption |

The vault file is JSON and stores ciphertext, authentication data, and wrapping entries (which contain only the wrapped vault key, KDF parameters, and an optional label). New v4 files use the GCM tag instead of a separate HMAC. Format-changing writes on legacy vaults retain an encrypted recovery snapshot of the prior file. No plaintext secrets, master password, or plaintext vault key are written to disk.

## Vault file format

```json
{
  "version": 4,
  "wrapping_entries": [
    {
      "id": "a1b2c3d4...",
      "label": "master",
      "kdf": { "algorithm": "argon2id", "iterations": 2, "memory_kib": 19456, "parallelism": 1, "salt": "..." },
      "wrap_version": 2,
      "wrapped_vault_key": "base64(nonce || ciphertext || tag)"
    }
  ],
  "encrypted_data": "base64(nonce || ciphertext || tag)"
}
```

## Removing a vault

```bash
# Remove from config and delete the vault file
rosec provider remove local

# Remove from config but keep the file on disk
rosec provider detach local
```
