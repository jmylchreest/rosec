---
type: documentation
title: "Bitwarden Secrets Manager Provider"
---


The `bitwarden-sm` provider connects rosec to a [Bitwarden Secrets Manager](https://bitwarden.com/products/secrets-manager/) project using a machine account access token. It is designed for server or CI/CD use cases where secrets need to be available to automated processes without a human entering a master password interactively.

> **License note:** The provider crate is licensed under the [Bitwarden SDK License Agreement](https://github.com/bitwarden/sdk-sm/blob/db735a12a8da505d99bec9498e3b21b4584acc6c/LICENSE), which is not OSI-approved. The SM provider is shipped as a separate WASM plugin (`rosec_bitwarden_sm.wasm`) and can be excluded at package time.

[Provider support](#provider-support) · [Compare providers](../capabilities/#provider-declarations)

## Requirements

- A Bitwarden Secrets Manager account with at least one project
- A machine account with an access token scoped to the desired project(s)
- The SM WASM plugin installed (see [Install](#install))

## Install

On Arch Linux, install `rosec-provider-bitwarden-sm-bin`. For a manual user installation, run these commands from the extracted provider release archive.

```sh
provider_dir="${XDG_DATA_HOME:-$HOME/.local/share}/rosec/providers"
mkdir -p "$provider_dir"
cp rosec_bitwarden_sm.wasm rosec_bitwarden_sm.wasm.policy.toml rosec_bitwarden_sm.wasm.minisig LICENSE-Bitwarden-SDK "$provider_dir/"
```

For a system-wide installation, place the same four files in `/usr/lib/rosec/providers/`.

Verify it is discovered:

```bash
rosec provider kinds
# bitwarden-sm    Bitwarden Secrets Manager
```

## Adding a Bitwarden SM provider

```bash
rosec provider add bitwarden-sm --id my-sm-project
```

Supply the organization ID when adding the provider. When you first unlock it, supply:

1. **Key encryption password** — used locally to encrypt and unlock the stored access token
2. **Access token** — a Bitwarden SM machine account access token (format: `0.<token-uuid>.<client-secret>:<base64-encryption-key>`)

Rosec encrypts the access token locally using the key encryption password.
After the first successful online unlock, existing encrypted registrations can migrate to the provider’s configuration-scoped storage.

## Config

```toml
[[provider]]
id   = "my-sm-project"
kind = "bitwarden-sm"

[provider.options]
organization_id = "your-organization-id"
# region = "eu"   # defaults to "us"
```

## Authenticating

```bash
# Unlock (prompts for key encryption password)
rosec provider my-sm-project unlock

# Re-register with a new access token (e.g. after rotation)
rosec provider my-sm-project unlock --force
```

With `--force`, enter the key encryption password and the complete machine account token. A successful replacement retires the previous login-password enrollment. If you enter the saved token with its current key encryption password and Bitwarden rejects it, Rosec revokes that enrollment. A rejected replacement token leaves the existing enrollment available.

## Unlock flow

Online unlock uses the key encryption password to open the stored machine account token.
Rosec uses that token to fetch the secrets this machine account can read.

### Enable offline unlock

Add `offline_cache = true` to the provider entry, above `[provider.options]`.
Then authenticate online to create the first encrypted, read-only snapshot.
If you tested the preliminary JSON snapshot build of PR #188, authenticate
online again to replace that snapshot before your next offline unlock.

To enroll your Linux login password for the snapshot, run:

```bash
rosec provider my-sm-project password add --login-password --label pam
```

Rosec binds the snapshot to this provider, server, organization, and machine account
token registration. The snapshot holds secret data. It excludes the machine account
token and the Bitwarden session token. The `[provider.cache].max_age_days` setting
controls how long offline unlock can use the last confirmed sync. When half of a
finite cache lifetime has elapsed, the next scheduled check requests a full sync
even if the secrets are unchanged. A temporary identity or API outage allows an
ordinary password unlock to use a fresh snapshot. Authenticate online with your
key encryption password to resume sync after an offline unlock.

With offline caching enabled, Rosec sends a credential-free `GET` to the API
server’s `/alive` route before online unlock and sync. Any HTTP response,
including a proxy’s `404`, lets the real request proceed. If the server cannot
be reached, an ordinary password unlock can use a fresh encrypted snapshot.
With caching disabled, Rosec contacts the identity and secrets APIs directly.

Setting `offline_cache = false` revokes the Linux login-password enrollment and
removes the snapshot. Re-enabling it requires a fresh online enrollment. A
confirmed rejection of the registered machine account token revokes the PAM
enrollment when Rosec next checks the token online.

## Accessing secrets

SM secrets appear in the unified namespace alongside items from other providers:

```bash
rosec search
rosec get name="DATABASE_URL"
```

## Attribute model

| Attribute | Value |
|---|---|
| `rosec:type` | `secret` |
| `sm.key` | Secret name, also used as the item label |
| `sm.id` | Secret UUID |
| `sm.project_id` | Project UUID, when available |
| `sm.project` | Project name, when available |
| `rosec:provider` | Configured provider ID |

The sensitive `password` attribute contains the secret value, falling back to the note if the value is empty. D-Bus clients retrieve it with `GetSecret`.

## Rotating the access token

```bash
rosec provider <id> unlock --force
```

Enter the key encryption password, then paste the new access token. The stored credentials are re-encrypted with the same password.

## Rotating the key encryption password

```bash
rosec provider <id> unlock --force
```

Enter the new key encryption password and supply the machine account token again. After online authentication succeeds, enroll the Linux login password again if you use PAM unlock.

## Multiple SM projects

Add a provider for each project with a distinct ID:

```bash
rosec provider add bitwarden-sm --id infra-secrets
rosec provider add bitwarden-sm --id app-secrets
```

## Security notes

The host encrypts the registered token on disk. In the current credential format, Argon2id combines the local password, a random registration salt and the host’s machine secret. HKDF-SHA256 then derives provider-specific key material. You supply the machine account token during registration or replacement. Subsequent online unlocks use the password to open the stored registration.

## Provider support

[Declared capabilities and policy options](../../provider-bitwarden-sm/).

The WASM host can add `LoginPassword` when enrollment is ready, offline caching is enabled and the provider declares `OfflineCache`. Pending cache cleanup suppresses it.
