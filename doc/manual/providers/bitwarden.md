---
type: documentation
title: "Bitwarden Password Manager Provider"
---


The `bitwarden-pm` provider connects rosec to a Bitwarden (or Vaultwarden) account. Items in your vault are available read-only via the D-Bus Secret Service API. SSH keys are loaded into the built-in SSH agent automatically.

[Provider support](#provider-support) · [Compare providers](../capabilities/#provider-declarations)

## Requirements

- A Bitwarden account (bitwarden.com, or a self-hosted Vaultwarden instance)
- `rosecd` running

## Adding a Bitwarden provider

```bash
rosec provider add bitwarden-pm --id bitwarden
```

Supply your account email. Set `base_url` for a self-hosted server. Use the provider ID from the command above when unlocking.

On first use, device registration is required. rosec registers itself as a device in your Bitwarden account (visible under Account Settings → Security → Devices). You may be asked to approve the login via email or your two-factor method.

To use a custom ID:

```bash
rosec provider add bitwarden-pm --id personal
rosec provider add bitwarden-pm --id work
```

## Config

```toml
[[provider]]
id   = "bitwarden"
kind = "bitwarden-pm"
# tls_mode = "system"   # use OS trust store (for self-signed / private CA certs)

[provider.options]
email    = "user@example.com"
# base_url = "https://vaultwarden.example.com"   # omit for bitwarden.com
# two_factor_remember_days = 7  # optional; default 0, maximum 30
```

> **Self-hosted with a private CA?** If your Vaultwarden instance uses a
> certificate signed by a private CA, set `tls_mode = "system"` and make sure
> the CA is installed in your OS trust store. A bare self-signed certificate
> will not work — you need a proper CA that signs a leaf server certificate
> (otherwise TLS verification fails with `CaUsedAsEndEntity`). See the
> [FAQ](../../faq/) for details and certificate generation instructions.

## Authenticating

```bash
# Normal unlock (prompts for master password)
rosec provider bitwarden unlock

# Re-register the device (e.g. after rotating API credentials)
rosec provider bitwarden unlock --force
```

## Syncing

Rosec checks the Bitwarden or Vaultwarden account revision at the configured
refresh interval. The first check after unlock downloads the vault and records
the server revision. If the revision stays the same, subsequent checks skip
the download and leave the encrypted cache untouched.

Rosec downloads the vault again if the revision changes or the server cannot
provide a valid revision. To catch missed changes, Rosec also downloads it on
the first scheduled check at least an hour after the last successful sync.

Sync notifications, manual syncs, cache renewal and retries after a failed
cache write bypass the revision check. The next scheduled check downloads
the vault once to establish a fresh revision.

Run this command to sync immediately.

```bash
rosec sync
```

## Offline vault cache

When Bitwarden is unreachable during unlock, rosec can restore the encrypted
vault snapshot using your master password. The snapshot is eligible for offline
restore for 10 days after the last successful online unlock or sync that
confirmed it, even if the vault contents stayed the same.

Set a different limit under your existing Bitwarden provider:

```toml
[provider.cache]
max_age_days = 3
```

Set `max_age_days = 0` to disable the local age check. Set `offline_cache = false`
directly in the provider entry to disable offline vault caching. Bitwarden refresh
tokens and remembered two-factor login each follow their own expiry policy.
See [provider cache configuration](../../configuration/#providercache--offline-vault-freshness).

To restore this snapshot at password login, enroll while online with
`rosec provider <id> password add --login-password --label pam`. Use your Bitwarden
provider ID from `rosec provider list`. After enrollment, `rosec status` shows
`enrolled,remote`. [PAM setup](../../pam/)

## Accessing items

All Bitwarden items are available through the standard D-Bus Secret Service API. Use `rosec` to search and retrieve:

```bash
# List all items
rosec search

# Filter by type or attribute
rosec search type=login
rosec search username=alice
rosec search uri=github.com

# Retrieve a secret value (pipeable)
rosec get name="GitHub token"

# Inspect all attributes for an item
rosec inspect <item-id>
```

## Attribute model

rosec exposes Bitwarden fields as flat attributes:

| Attribute | Value |
|---|---|
| `type` | `login`, `card`, `identity`, `note` |
| `username` | Login username |
| `uri` | Primary URI |
| `totp` | TOTP seed (sensitive) |
| `number` | Card number (sensitive) |
| `custom.<name>` | Custom fields |

Custom fields are prefixed with `custom.` to avoid collision with built-in names. Sensitive attributes (password, TOTP, card number, notes) are never exposed in D-Bus `Attributes` — they are only retrievable via `GetSecret`.

## SSH keys

SSH keys stored as Bitwarden items (type: SSH key, or login items with SSH key fields) are loaded automatically into the built-in agent. In Bitwarden, add a custom field named `ssh_host` or `ssh-host` with one host pattern per line to generate SSH config snippets. See [SSH agent](../../ssh-agent/).

## Two-factor authentication

When your Bitwarden account has two-factor authentication enabled, rosec will
detect the 2FA challenge during unlock and prompt you on the terminal.

### Supported methods

| Method | Bitwarden code | How it works in rosec |
|--------|:--------------:|------|
| **Authenticator app (TOTP)** | 0 | Prompts for a 6-digit code from your authenticator app |
| **Email** | 1 | Prompts for the code sent to your account email |
| **YubiKey OTP** | 3 | Touch your YubiKey; the OTP is typed directly into the terminal |
| **Duo (passcode)** | 2, 6 | Prompts for a Duo bypass code or passcode |

If multiple methods are available, rosec shows a numbered list and lets you choose.

### Not yet supported

| Method | Notes |
|--------|-------|
| **FIDO2 / WebAuthn** | Requires host-side hardware key access; not yet implemented |
| **Duo push / call** | Requires browser redirect; only passcode mode is supported |

### Remember two-factor login (optional)

This corresponds to Bitwarden’s “Don’t ask again on this device for 30 days”
option (also called “Remember me” in its help documentation).

To remember a successful two-factor login, add this to your existing provider options
and restart `rosecd`:

```toml
[provider.options]
email = "user@example.com"
two_factor_remember_days = 7
```

The default is `0` (disabled). Set a whole number of days; values above `30` are
capped at `30`. Negative, fractional and non-numeric values are rejected.
After you next complete two-factor authentication, rosec
requests Bitwarden's remembered-device token. Subsequent full logins can use that
token instead of prompting for a new code. Bitwarden controls its validity
(normally up to 30 days); rosec also refuses tokens after your configured number
of days, measured from the original receipt rather than the last use. Reducing
the setting applies the shorter limit to existing tokens after restart. A
self-hosted server may enforce a shorter period. Expired or rejected tokens fall
back to the normal two-factor challenge.

Your **master password is still required on every unlock**. rosec stores the
server-issued token, never your TOTP seed or one-time code. The token is scoped to
the account email, identity server URL and device ID. It is stored in a small,
separate encrypted authentication record under
`$XDG_DATA_HOME/rosec/scoped/auth-cache/` (normally
`~/.local/share/rosec/scoped/auth-cache/`). The encryption key is derived from your master
password and machine key, bound to the provider, and uses a distinct purpose from
the offline vault-cache key. Files are written atomically with mode `0600`.

This record contains only the remember token and its account/server/device and
expiry metadata. It contains no vault passwords, notes, items or decryption keys.
Online unlock reads only this authentication record; the full vault cache is
reserved for offline restoration. Remembering 2FA works independently of
`offline_cache`, including when offline vault caching is disabled.

Remembering 2FA trades fewer prompts for less frequent second-factor verification.
Enable it only on a device you trust. This setting does not impose a periodic
reauthentication schedule: existing refresh-token sessions and offline unlock
continue to follow their existing rules.

To stop using remembered tokens, remove `two_factor_remember_days` or set it to `0`, then
restart `rosecd`. The next online unlock deletes the saved authentication record.
Expired or rejected tokens are also removed when the plugin requests a fresh
second factor; a wrong password cannot erase a valid saved record. Removing the
provider deletes its auth record. Disabling the option
does not revoke existing sessions or server-issued tokens; use Bitwarden's session
revocation controls if you need to revoke access.

When upgrading from v0.1.0, complete a fresh two-factor login to create the
configuration-scoped record. Disabling remembered tokens and unlocking online,
or explicitly removing or detaching the provider, also deletes the old
`$XDG_DATA_HOME/rosec/auth-cache/<provider-id>.bin` file. Older installations
sharing that data directory and provider ID will prompt for two-factor
authentication again. Other configurations retain their scoped records.

### Example

```
Master Password: ********
Two-factor authentication required.
Available methods:
  [1] Authenticator app (TOTP)
  [2] Email code
Choose method: 1

Authenticator app (TOTP): 123456
vault unlocked: ciphers=42
```

## Multiple accounts

Add a second provider with a different ID:

```bash
rosec provider add bitwarden-pm --id work
```

Items from both accounts appear in the unified namespace. Use `rosec search` to filter by provider if needed.

## Vaultwarden / self-hosted

Set `base_url` to your instance URL:

```bash
rosec provider add bitwarden-pm base_url=https://vaultwarden.example.com
```

Or in config:

```toml
[provider.options]
email    = "user@example.com"
base_url = "https://vaultwarden.example.com"
```

## Security notes

- The master password is used to decrypt the vault key locally and is never transmitted to the server
- The vault key and decrypted items are held in memory only while the provider is unlocked
- All memory containing key material or decrypted secrets is zeroized on lock or shutdown
- Device registration credentials are stored encrypted on disk, wrapped by the master password

## Provider support

[Declared capabilities and policy options](../../provider-bitwarden-pm/).

The WASM host can add `LoginPassword` when enrollment is ready, offline caching is enabled and the provider declares `OfflineCache`. Pending cache cleanup suppresses it.
