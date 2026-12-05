---
type: documentation
title: "FAQ"
---



## Is this a drop-in replacement for GNOME Keyring?

For the Secret Service API, yes. Applications using `libsecret`, `secret-tool`, or talking to `org.freedesktop.secrets` directly will work unchanged. `rosec enable` writes the systemd / D-Bus activation files needed to take over the bus name from `gnome-keyring-daemon`.

The one `gnome-keyring-daemon` component rosec doesn't provide is the **PKCS#11** module (certificate and crypto-token storage) — if you depend on that, keep gnome-keyring installed for it alone. Its SSH agent *is* covered: rosec ships its own (see [Where do SSH keys come from?](#where-do-ssh-keys-come-from) below), and `rosec enable --mask` masks gnome-keyring's SSH autostart so the two don't both try to own the agent.

If you have existing `~/.local/share/keyrings/*.keyring` files, the `gnome-keyring` provider mounts them read-only inside rosec so you can migrate without retyping every secret. See [GNOME Keyring provider](../providers/gnome-keyring/).

## Can Flatpak apps use rosec?

Yes. rosec implements the XDG Desktop Portal's Secret backend, so sandboxed apps get their secrets from your providers automatically — including ones originally stored by gnome-keyring or oo7. See [Flatpak app secrets](../portal/).

## Why does `gnome-keyring-daemon` keep stealing the bus name back?

Several distros ship XDG autostart entries that launch gnome-keyring before user services come up. `rosec enable --mask` masks the autostart files (`~/.config/autostart/gnome-keyring-*.desktop` set to `Hidden=true`) and the D-Bus activation file. If something keeps re-creating these (e.g. a desktop environment update), run `rosec enable --mask`. Full diagnosis in [Troubleshooting](../troubleshooting/).

## How is the master password stored?

The local vault uses PBKDF2-SHA256 to derive a wrapping key from each unlock password. Those keys wrap the vault key. See [local vault key wrapping](../providers/local/#key-wrapping) for how to add or change an unlock password.

## Where do SSH keys come from?

Three discovery paths, all transparent — rosec doesn't care which provider an item lives in:

1. **Native SSH-key items** — Bitwarden's first-class SSH Key item type, or the local vault's `--generate-ssh-key` flow.
2. **PEM scan** — `notes`, `password`, and any hidden custom field is scanned for `-----BEGIN ... PRIVATE KEY-----` blocks. So you can keep keys as Secure Notes if you want.
3. **KeePassXC SSH Agent integration** — entries with a `KeeAgent.settings` attachment + an embedded private-key attachment. Encrypted keys are decrypted with the entry's *Password* field. See [providers/keepassxc-file](../providers/keepassxc-file/#ssh-keys).

Once discovered, keys are exposed through the rosec SSH agent at `$XDG_RUNTIME_DIR/rosec/ssh/agent.sock` and the `ssh/keys/by-name/`, `by-fingerprint/`, `by-host/` FUSE views.

## Can I write my own provider?

Yes — providers other than `local` are Extism WASM guests. You implement a small set of `plugin_fn` exports and the daemon does the rest (D-Bus surface, prompting, locking, sync, SSH agent integration). See the [WASM Provider Guide](../developers/wasm-provider-guide/) for the function contract, host-import reference, and offline-cache protocol.

## Why two FUSE mounts and not just one?

`$XDG_RUNTIME_DIR/rosec/ssh/` and `$XDG_RUNTIME_DIR/rosec/totp/` have different lifetimes and different access patterns:

- The **SSH agent** mount carries public keys and a generated `~/.ssh/config` snippet. It's static between syncs.
- The **TOTP mount** carries live, time-varying codes — every `read()` recomputes the current code from the seed. Putting these under the same tree would mean the TOTP filesystem invalidates the kernel cache continuously, which would force re-stat of every SSH entry too.

Both mounts are gated by `[service]` flags (`ssh_fuse = true`, `totp_fuse = true`); set either to `false` to disable.

## What's the threat model?

- **Trusted:** the local user account, `rosecd`'s own process, and any process that can read your `~/.config/rosec` or `$XDG_RUNTIME_DIR/rosec` (which is your account already).
- **Sandboxed:** WASM provider plugins. They can only touch host paths they were granted via the per-provider allow-list; network access is per-provider via `allowed_hosts`. They can't escape into the host filesystem or talk to D-Bus directly.
- **Out of scope:** root, kernel, hardware. If your machine is compromised at that level, no userspace daemon helps.

## A Chromium-based browser says "Encrypted keystore changed". How do I fix it?

Check whether two providers expose different Safe Storage items for the same browser. Follow the [diagnosis and recovery steps](../troubleshooting/).

## Can rosec verify signed git commits locally?

Yes — rosec's SSH FUSE synthesises an `allowed_signers` file from the keys you've tagged for git signing. Add a `custom.ssh_signing_principal` field (value: your email) to each SSH-key vault item, then:

```bash
git config --global gpg.ssh.allowedSignersFile \
  "$XDG_RUNTIME_DIR/rosec/ssh/allowed_signers"
```

`git log --show-signature` now reports `Good "git" signature` for commits signed by any tagged key. Only tagged keys land in the file, so untagged server-access keys in rosec can't be used to spoof commits. Full details in the [SSH agent guide](../ssh-agent/#git-signature-verification-allowed-signers).

## Does rosec sync?

The daemon doesn't sync between machines — it's a local daemon. Individual providers may sync from their own remote source (Bitwarden and Proton Pass do, KeePassXC reloads from the kdbx file on save, gnome-keyring is read-only). For multi-machine "same vault everywhere" use-cases, the cleanest path is a synced Bitwarden or Proton Pass account, or a kdbx file under Syncthing.
