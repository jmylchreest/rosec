---
type: documentation
title: "Proton Pass"
---


**Experimental provider.**

The `protonpass` WASM provider reads a Proton Pass vault directly through Proton's
API using a personal access token (PAT). It does not invoke the Proton CLI at
runtime. The plugin is read-only and separately distributed under GPL-3.0-or-later.
Use a matching rosec host version and keep plugin signature verification enabled.

[Provider support](#provider-support) · [Compare providers](../capabilities/#provider-declarations)

## Authentication and use

A PAT must grant access to the desired vault; viewer permission is sufficient.
The token's encryption-key component stays local to the guest. The provider exchanges
the token portion for an API session and decrypts share keys, item keys and contents.
Account passwords and account TOTP are not needed by the plugin itself.

Install the signed `rosec-provider-protonpass` release bundle (WASM, policy and
signature together), or the `rosec-provider-protonpass-bin` AUR package.
The `rosec-git` source package also bundles this provider and its licence notices.
The Git package records hashes for the bundled plugin and policy so the host can verify them.
Run `rosec provider add protonpass --id proton`, or add this entry to your configuration:

```toml
[[provider]]
id = "proton"
kind = "protonpass"
offline_cache = true
```

### Obtain a personal access token

You can create the token in **Proton Pass web → Settings → Access tokens → New token**.
Choose a name and expiry, select the vaults rosec should read, and leave **Use for
AI agent** off. Copy the complete token when shown: Proton does not show it again.
See [Proton's access-token guide](https://proton.me/support/pass-access-tokens)
for current plan eligibility and the web interface. This provider uses a normal
PAT, not an AI-agent token.

Alternatively, install the official `pass-cli` from
[Proton's installation instructions](https://protonpass.github.io/pass-cli/get-started/installation/).
The following commands were checked against CLI 2.4.2:

```sh
pass-cli login
# Complete the browser login, or use: pass-cli login --interactive
pass-cli vault list
pass-cli personal-access-token create --name rosec --expiration 3m
pass-cli personal-access-token access grant \
  --personal-access-token-name rosec --vault-name "Personal" --role viewer
pass-cli personal-access-token access list-access --personal-access-token-name rosec
```

Replace `Personal` with your vault name; repeat the grant for each vault. If names
are ambiguous, use `--personal-access-token-id PAT_ID --share-id VAULT_SHARE_ID`
instead. These IDs are identifiers, **not the secret token**. New CLI-created
PATs initially have no vault access. Use vault grants; item-only/group shares are
not supported by this provider.

The create command displays `PROTON_PASS_PERSONAL_ACCESS_TOKEN=pst_…::…`.
Copy just the full **`pst_…::…` value**, including both parts, into rosec's secure
prompt. Do not copy the environment-variable name, put the token in TOML, pass it
on a command line, or save it in shell history. Avoid recording the terminal while
creating it. You can log out of `pass-cli` once registration is complete; rosec
operates directly against the API and does not depend on that CLI session.

### Register and unlock

There are three different credentials:

| Credential | Where it is used |
|---|---|
| Proton account password and 2FA | Proton's web/CLI login to create/manage a PAT. Never requested by this plugin. |
| Complete PAT (`pst_…::…`) | Enter once at the `rosec provider proton unlock` prompt; stored encrypted locally. Grants access to selected vaults until expiry/revocation. |
| Local unlock passphrase | Choose in rosec's registration prompt; enter for subsequent unlocks. Not stored and not sent to Proton. |

```sh
rosec provider proton unlock
rosec provider proton sync
rosec search rosec:provider=proton
rosec get ITEM_ID
```

Replace `ITEM_ID` with an ID from the search results.

### Enroll for PAM login unlock

After registration, while online with offline caching enabled, run:

```sh
rosec provider proton password add --login-password --label pam
rosec status
```

The Linux login password unlocks a fresh local snapshot. Look for `enrolled,remote` beside `proton`. After upgrading from v0.1.0, unlock online once to create a snapshot bound to the current registration. [PAM setup](../../pam/)

## Provider support

[Declared capabilities and policy options](../../provider-protonpass/).

The WASM host can add `LoginPassword` when enrollment is ready, offline caching is enabled and the provider declares `OfflineCache`. Pending cache cleanup suppresses it.
